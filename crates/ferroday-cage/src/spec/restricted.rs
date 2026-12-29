//! The restricted profile: a builder loaded from a source the consumer does
//! not control, held to a policy that refuses what maps the host in.

use super::CageBuilder;
#[cfg(not(feature = "hardening"))]
use super::HardeningUnsupported;
use super::mount::Mount;
use super::network::Network;
use crate::error::ConfigError;

/// A [`CageBuilder`] deserialized under the restricted policy, for a profile
/// from a source the consumer does not control.
///
/// Deserializing a profile straight into a [`CageBuilder`] trusts it as
/// code-equivalent configuration (see the builder's "Trust" section): the
/// profile can bind any host path, issue raw mounts, share the host network
/// namespace, and overmount the sandbox's managed mounts. When the profile
/// comes from an untrusted source — a repository, a download, a multi-tenant
/// store — deserialize it into a `RestrictedProfile` instead, in the same
/// serde format, and give the sandbox its root with the consumer's own call:
///
/// ```toml
/// command = "/usr/bin/make"
/// workdir = "/build"
///
/// [env]
/// CARGO_HOME = "/cache/cargo"
/// ```
///
/// # What the restricted policy refuses
///
/// This list is the policy: the refusals the code makes are held to it, and
/// every other description of the policy refers here. A profile using any entry
/// is refused, and the refusal names the entry in the words it has here.
///
/// The operations that map host resources into the sandbox, write to the host
/// outside it, or share a host namespace, and the settings that turn off a
/// protection of the sandbox's or of the consumer's own mounts and limits:
///
/// - a root filesystem (`rootfs`). A rootfs is bound onto itself read-write and
///   pivoted to `/`, and the launch makes the mount points of the managed
///   `/proc`, `/dev` and `/tmp` in it, which stay on the host, so a profile
///   naming a host directory would reach and write that subtree. The root is
///   the consumer's to give after loading, with
///   [`rootfs`](CageBuilder::rootfs) naming a directory it controls, and an
///   empty root (`empty-rootfs`) is admitted.
/// - a bind mount, and a raw mount (`kind = "bind"`, `kind = "raw"`). Each maps
///   a host resource in: a host path, or whatever a raw mount's source, type,
///   and data reach.
/// - a symbolic link (`kind = "symlink"`). The setup makes it before any
///   confinement applies, and in a plain rootfs it stays on the host after the
///   sandbox exits: a link at `/etc/ld.so.preload`, pointing at a path a
///   confined command can write, reaches every later sandbox on that tree.
/// - a hide by pattern (`kind = "hide-matching"`). It maps nothing in, but the
///   build reads every directory of a tree of the consumer's for it, as many
///   times as the profile asks. A hide of a path is admitted.
/// - host networking (`network = "host"`).
/// - an overlay root (`[overlay]`), and an overlay mounted at a path
///   (`kind = "overlay"`). Each upper, with a work directory beside it, is
///   created at whatever host path the profile names, where a rootfs must
///   already exist, and each lower maps a host path in.
/// - the host's own root (`host-rootfs`), which maps the host's whole tree in,
///   and a path the host's root hides taken back (`reveal`), which a
///   consumer's own [`host_rootfs`](CageBuilder::host_rootfs) after loading
///   would honor.
/// - the managed mounts turned off (`managed-mounts = false`), which takes back
///   what `reveal` would, should the consumer root the sandbox on the host's own
///   root, whose default hides are managed mounts.
/// - the managed `/proc`, `/dev` or `/tmp` turned off (`mount-proc`,
///   `mount-dev` or `mount-tmp = false`). Each is a filesystem of the sandbox's
///   own, which goes with it. Without one the command has the root's directory
///   instead, so what it writes in `/tmp` or `/dev` stays in the root the
///   consumer gave and is there for the next sandbox on it, and so does the
///   mount point of a mount the consumer places beneath one. On the host's own
///   root the build hides the host's directory in its place.
/// - vsock allowed (`allow-vsock = true`), through which the command reaches the
///   hypervisor's host, or the host's own services, past any network namespace.
/// - the mount filter turned off (`mount-filter = false`). It keeps the names
///   the sandbox's mounts rest on from the command, those of the consumer's own
///   mounts included, where it adds some inside a tree the command can write.
/// - the host PID namespace (`pid-namespace = false`). The managed `/proc` is
///   then the host's own, bound in read-write, through which the command can
///   read and signal every host process of its user.
/// - a cgroup parent (`parent` in `[cgroup]`), a host directory each launch
///   creates a cgroup in and enables controllers on for every cgroup beneath
///   it.
/// - the cgroup limits waived without a parent (`required = false` in
///   `[cgroup]`), which waives the consumer's own limits too, where it adds
///   them and names no parent.
/// - a processor weight above the default (`cpu-weight` above 100 in
///   `[cgroup]`). A weight is a share against the sandbox's siblings beneath
///   the parent the consumer names, so one above the kernel's default takes
///   their processor time.
///
/// How long the sandbox runs past its caller, which is the caller's to decide:
///
/// - the tie to the caller's lifetime (`stop-with-caller`), either way. A
///   profile that unties a [started](super::Cage::start) sandbox from its
///   caller leaves it running once the consumer drops the handle, with nothing
///   left to stop it, and one that ties a spawned command decides for the
///   consumer how long it may run.
///
/// The hardening that a consumer's own trusted calls add to rather than
/// replace, since the profile's part would then widen the consumer's
/// confinement:
///
/// - a Landlock filesystem grant (`landlock-fs`), and a Landlock network grant
///   (`landlock-net`). Grants are an allow-list the builder only appends to,
///   so the profile's would be added to the consumer's.
/// - a kept capability set (`keep-caps`), which survives the switch to a
///   consumer's non-root [`run_as`](CageBuilder::run_as) identity.
/// - the unix-socket restriction turned off (`resolve-unix = false`), which
///   would take the restriction away from the host's own root, which applies
///   it by default, should the consumer root the sandbox there.
///
/// Everything else is admitted, so a restricted profile still shapes the
/// sandbox: an empty root, a read-only root, writable mounts that run nothing
/// (`noexec-writable`), the sizes of the managed `/tmp` and `/dev/shm`, a hidden
/// path or one made read-only, the command, its arguments, environment, and
/// working directory, path lookup, the hostname, the stream dispositions, the
/// resource limits and the cgroup limits that only narrow, the identity map, the
/// run-as and presented identities, the base environment, the nameservers and
/// the wait of the managed `resolv.conf`, and that file turned off. So is the
/// hardening that only removes: a seccomp policy, a full capability drop
/// (`drop-caps`), the Landlock scopes, and the unix-socket restriction turned
/// on, each of which a consumer's own call replaces.
///
/// # What the restricted policy does not constrain
///
/// The policy bounds what the profile may *map in*, not the host authority the
/// resulting command wields, which remains the calling user's:
///
/// - **The root's reach.** The rootfs the consumer gives is bound onto itself
///   read-write and pivoted to `/`, so the command gets read-write access,
///   bounded by the calling user's credentials, to that directory, and the
///   launch leaves the mount points of its managed mounts in it. A consumer
///   gives a directory it means the command to have, never the host's root,
///   which [`build`](CageBuilder::build) refuses, by its path or as the same
///   directory under another, such as a bind mount of `/`.
/// - **Identity.** A range [`identity_map`](CageBuilder::identity_map) and a
///   [`run_as`](CageBuilder::run_as) identity survive the filter. Under the
///   bundled delegates this is safe: each validates the requested ids against
///   the caller's own authority (`CAP_SETUID`/`CAP_SETGID` and the readable
///   map, or the caller's `/etc/subuid` allocation). A consumer that supplies
///   a custom privileged [`id_mapper`](CageBuilder::id_mapper) must validate
///   the profile-supplied outside ids against the caller's authority itself;
///   otherwise a profile could map host root into the sandbox.
///
/// [`into_builder`](Self::into_builder) yields the validated builder, which the
/// consumer extends with its own trusted calls — including any binds it means
/// to allow — before [`build`](CageBuilder::build).
///
/// # The refusal as a value
///
/// Deserializing a `RestrictedProfile` reports a forbidden operation through
/// the serde format's own error, as text, since that is the only error a
/// `Deserialize` can return. A consumer that matches on the refusal
/// deserializes a [`CageBuilder`] instead and converts it with
/// [`RestrictedProfile::try_from`], which holds it to the same policy and
/// returns [`ConfigError::ProfileOperationForbidden`]:
///
/// ```
/// use ferroday_cage::{CageBuilder, ConfigError, RestrictedProfile};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let builder: CageBuilder = toml::from_str("network = \"host\"\n")?;
/// match RestrictedProfile::try_from(builder) {
///     Err(ConfigError::ProfileOperationForbidden { operation, .. }) => {
///         assert_eq!(operation, "host networking");
///     }
///     other => panic!("host networking is refused: {other:?}"),
/// }
/// # Ok(())
/// # }
/// ```
///
/// [`ConfigError::ProfileOperationForbidden`]: crate::ConfigError::ProfileOperationForbidden
#[derive(Debug, Clone)]
pub struct RestrictedProfile(CageBuilder);

impl RestrictedProfile {
    /// The validated builder, for extending with the consumer's own trusted
    /// calls and building into a [`Cage`]. What those calls add to and what they
    /// replace is set out under
    /// [Composing over a loaded
    /// profile](CageBuilder#composing-over-a-loaded-profile).
    ///
    /// [`Cage`]: crate::spec::Cage
    pub fn into_builder(self) -> CageBuilder {
        self.0
    }
}

/// Holds a builder to the restricted policy, as deserializing a
/// `RestrictedProfile` does, and returns the refusal as a value.
impl TryFrom<CageBuilder> for RestrictedProfile {
    type Error = ConfigError;

    /// Accepts `builder` under the restricted policy, or refuses it with
    /// [`ConfigError::ProfileOperationForbidden`] naming the first forbidden
    /// operation it uses.
    fn try_from(builder: CageBuilder) -> Result<RestrictedProfile, ConfigError> {
        builder.check_restricted()?;
        Ok(RestrictedProfile(builder))
    }
}

impl<'de> serde::Deserialize<'de> for RestrictedProfile {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        RestrictedProfile::try_from(CageBuilder::deserialize(deserializer)?)
            .map_err(|err| serde::de::Error::custom(crate::failure::ErrorChain::new(&err)))
    }
}

/// The restricted policy's check of a configuration.
impl CageBuilder {
    /// Rejects the profile operations the restricted policy reserves for a
    /// trusted profile, which [`RestrictedProfile`] lists, naming the first one
    /// the builder uses. Backs [`RestrictedProfile`]'s conversion from a
    /// builder, and through it its deserialization.
    fn check_restricted(&self) -> Result<(), ConfigError> {
        // Destructured exhaustively, with no `..`: a new builder field fails to
        // compile here until someone classifies it, so the untrusted-profile
        // surface cannot widen by omission. A knob that reaches the host, or
        // that a consumer's own trusted calls would add to rather than replace,
        // belongs in the examined group below; anything else is bound to `_`
        // here as a deliberate record that it was considered and allowed. The
        // examined fields are matched exhaustively in turn, so a new `Mount` or
        // `Network` variant, or a new part of the hardening request, is
        // classified the same way.
        //
        // It carries a second duty. `RestrictionBuilder` is this type's
        // deliberate twin, and a field added here without a counterpart there
        // is how the two come apart; the test beside that type destructures it
        // the same way, and between them neither grows a field the other has
        // not been asked about. `Exec` states a command's fields a third time,
        // and the test beside it classifies each against this type's.
        let CageBuilder {
            // Examined below: each can reach host resources, or widen what the
            // consumer configures after loading.
            mounts,
            network,
            overlay,
            pid_namespace,
            hardening,
            // Examined below: a host directory bound in read-write.
            rootfs,
            // A tmpfs of the sandbox's own maps nothing of the host in; what
            // the profile could then put in it, it could not bind there.
            empty_rootfs: _,
            // Examined below: the host's whole tree, and a default hide of it
            // taken back.
            host_rootfs,
            // It takes the root from the command's writes and gives it nothing, and
            // a root of the consumer's stays as the consumer says after loading.
            read_only_rootfs: _,
            // It takes running a program from the mounts the command can write,
            // and gives nothing.
            noexec_writable: _,
            reveal,
            command: _,
            args: _,
            hostname: _,
            workdir: _,
            // A stream disposition reaches no host resource a profile could not
            // already reach: `Inherit` is what a launch does anyway, `Null` only
            // narrows, and `Fd` has no serial form and so cannot appear in a
            // profile at all.
            stdin: _,
            stdout: _,
            stderr: _,
            // Examined below: each keeps the host's own out of view should
            // the consumer root the sandbox on the host's own root.
            mount_proc,
            mount_dev,
            mount_tmp,
            managed_mounts,
            // Each bounds a tmpfs of the sandbox's own. One above the kernel's
            // default reaches no more than the command's own memory does, which
            // a cgroup limit bounds, and a consumer's own call replaces it.
            tmp_size: _,
            shm_size: _,
            resolv_conf: _,
            // Addresses written into a file of the launch's own, which maps
            // nothing of the host in.
            nameservers: _,
            // A line of the same file, which the command could wait out as well
            // without it.
            resolver_wait: _,
            // Examined below: it reaches past the sandbox's network.
            allow_vsock,
            // Examined below: it holds the consumer's own mounts as much as the
            // profile's.
            mount_filter,
            // Opting out of the base environment removes variables, which
            // reaches no host resource the profile could not already reach.
            base_env: _,
            // Examined below: how long the sandbox outlives its caller.
            stop_with_caller,
            path_lookup: _,
            identity_map: _,
            run_as: _,
            // Changes only which id the command sees the caller as. It maps no
            // host id the single-identity map did not already, and the command
            // it presents is less privileged inside, not more.
            present_as: _,
            // A limit reaches nothing: it is set on the command process, and
            // can only lower a hard limit or move a soft one within the hard
            // limit the caller already had. Raising one takes
            // `CAP_SYS_RESOURCE` in the initial user namespace, and the process
            // that sets it has entered the sandbox's, which leaves a caller
            // that is root on the host without it too. The worst a profile can
            // do with one is constrain its own command.
            rlimits: _,
            // Code, and what this process found of the host, never part of a
            // profile: `serde(skip)` keeps each unset here.
            id_mapper: _,
            overlay_probed: _,
            env: _,
            // Examined below: a parent is a host directory a launch creates
            // cgroups in and enables controllers on.
            cgroup,
        } = self;

        // A rootfs is a host directory the sandbox gets read-write, which the
        // launch writes its mount points into; the consumer names one after
        // loading, as it names any bind it means to allow.
        if rootfs.is_some() {
            return Err(ConfigError::ProfileOperationForbidden {
                operation: "a root filesystem (rootfs)",
            });
        }
        if let Some(operation) = mounts.iter().find_map(restricted_mount_refusal) {
            return Err(ConfigError::ProfileOperationForbidden { operation });
        }
        match network {
            Network::Host => {
                return Err(ConfigError::ProfileOperationForbidden {
                    operation: "host networking",
                });
            }
            // A namespace of the sandbox's own, which reaches no host network.
            Network::Isolated | Network::None => {}
        }
        // Vsock passes through no network namespace, so what the match above
        // refuses would not close it.
        if *allow_vsock == Some(true) {
            return Err(ConfigError::ProfileOperationForbidden {
                operation: "vsock (allow-vsock = true)",
            });
        }
        // An overlay root reaches further onto the host than the rootfs it
        // layers over. The rootfs must already exist, so a profile naming one
        // reaches only a subtree that is already there; an upper is *created*,
        // along with a sibling work directory, at whatever host path the profile
        // names, and the preflight probe then runs in its parent. Reserve it for
        // a trusted profile, which sets it through `overlay` after loading.
        if overlay.is_some() {
            return Err(ConfigError::ProfileOperationForbidden {
                operation: "an overlay root",
            });
        }
        // The host's own root maps the host's whole tree in, read-only, and a
        // consumer that roots a restricted profile on it later would have the
        // profile's revealed paths shown where the default hides them.
        if *host_rootfs {
            return Err(ConfigError::ProfileOperationForbidden {
                operation: "the host's own root (host-rootfs)",
            });
        }
        if !reveal.is_empty() {
            return Err(ConfigError::ProfileOperationForbidden {
                operation: "a path the host's root hides taken back (reveal)",
            });
        }
        // Each of these is a protection that stands unless it is turned off.
        // The default hides of the host's own root, which a consumer can choose
        // after loading, are managed mounts, so turning those off takes back
        // what `reveal` would. The managed `/proc`, `/dev` and `/tmp` are the
        // sandbox's own and go with it, where the root's directories in their
        // place keep what the command writes for the next sandbox on the root.
        for (toggle, operation) in [
            (
                managed_mounts,
                "the managed mounts turned off (managed-mounts = false)",
            ),
            (
                mount_proc,
                "the managed /proc turned off (mount-proc = false)",
            ),
            (mount_dev, "the managed /dev turned off (mount-dev = false)"),
            (mount_tmp, "the managed /tmp turned off (mount-tmp = false)"),
            // The filter keeps the names the sandbox's mounts rest on from the
            // command, and the mounts that rest on one are as likely the
            // consumer's own, added after loading, as the profile's.
            (
                mount_filter,
                "the mount filter turned off (mount-filter = false)",
            ),
        ] {
            if *toggle == Some(false) {
                return Err(ConfigError::ProfileOperationForbidden { operation });
            }
        }
        // A shared host PID namespace is a host-resource mapping in disguise:
        // with `pid_namespace = false` the default `mount_proc` binds the
        // host's own `/proc` read-write into the sandbox (see
        // `push_proc_bind`), so the command can enumerate, read, and signal
        // every host process sharing its mapped uid — the same reach an
        // explicit `[[mount]] kind = "bind"` of /proc grants, which this
        // filter already rejects. Reserve it for a trusted profile.
        if !pid_namespace {
            return Err(ConfigError::ProfileOperationForbidden {
                operation: "the host PID namespace",
            });
        }
        // A cgroup parent names a host directory each launch creates a cgroup
        // in, and whose `cgroup.subtree_control` it enables controllers on,
        // which every sibling beneath the parent then has. Reserve it for a
        // trusted profile; the limits alone constrain only the sandbox, and
        // without a parent `build` refuses them.
        if cgroup.parent.is_some() {
            return Err(ConfigError::ProfileOperationForbidden {
                operation: "a cgroup parent",
            });
        }
        // The limits are the profile's own to narrow, but two settings reach
        // past its sandbox once the consumer names a parent, or adds limits of
        // its own. A weight is a share against the sandbox's siblings, so one
        // above the kernel's default takes their processor time. And
        // `required = false` waives every limit a launch without a parent
        // cannot apply, the consumer's own as much as the profile's.
        if cgroup.required == Some(false) {
            return Err(ConfigError::ProfileOperationForbidden {
                operation: "the cgroup limits waived without a parent (required = false)",
            });
        }
        if cgroup
            .cpu_weight
            .is_some_and(|weight| weight > crate::cgroup::DEFAULT_CPU_WEIGHT)
        {
            return Err(ConfigError::ProfileOperationForbidden {
                operation: "a processor weight above the default (cpu-weight above 100)",
            });
        }
        // Untied, a started sandbox runs on once the consumer drops its handle,
        // with nothing left to stop it; tied, a spawned command is held to a
        // lifetime the consumer did not choose. Either is the caller's to say.
        if stop_with_caller.is_some() {
            return Err(ConfigError::ProfileOperationForbidden {
                operation: "the tie to the caller's lifetime (stop-with-caller)",
            });
        }
        // The hardening request holds two parts a consumer's own calls add to
        // rather than replace, and the request classifies its own fields; see
        // `Request::restricted_refusal`.
        #[cfg(feature = "hardening")]
        if let Some(operation) = hardening.restricted_refusal() {
            return Err(ConfigError::ProfileOperationForbidden { operation });
        }
        // Without the feature the field is a placeholder, whose deserialization
        // has already refused any `[hardening]` table outright.
        #[cfg(not(feature = "hardening"))]
        let HardeningUnsupported = hardening;
        Ok(())
    }
}

/// The operation the restricted policy names a mount by, where it refuses the
/// mount, or `None` for a kind it admits.
///
/// Matched exhaustively, so a new kind of mount fails to compile here until it
/// is classified. Each kind is named on its own rather than as one "a mount", so
/// the refusal names what the profile actually asked for.
fn restricted_mount_refusal(mount: &Mount) -> Option<&'static str> {
    match mount {
        // Each maps a host resource in: a host path, or whatever a raw mount's
        // source, type, and data reach.
        Mount::Bind(_) => Some("a bind mount"),
        Mount::Raw(_) => Some("a raw mount"),
        // Maps its lowers in, and creates its upper and work directory at
        // whatever host path the profile names, as an overlay root does.
        Mount::Overlay(_) => Some("an overlay mount"),
        // A link maps nothing in, but it is made in the setup stage, before
        // Landlock, the run-as switch, or any capability drop applies, and on a
        // plain rootfs it stays on the host after the sandbox exits. A profile
        // could plant `/etc/ld.so.preload` in a rootfs a consumer shares between
        // sandboxes, pointing at a path a confined command can write. A
        // restricted profile can bind nothing, so an empty root, where links
        // persist nowhere, gains nothing from one either.
        Mount::Symlink(_) => Some("a symbolic link"),
        // Each takes something away from what the command sees or can write,
        // and maps nothing in: a hidden path is a tmpfs of the sandbox's own
        // or an empty file from one, and a path made read-only is the
        // sandbox's own tree, restricted. Neither creates anything where a
        // path is missing.
        Mount::Hide(_) | Mount::ReadOnly(_) => None,
        // It maps nothing in either, but has the build read a whole tree of the
        // consumer's, as many times as the profile asks.
        Mount::HideMatching(_) => Some("a hide by pattern"),
    }
}

/// Reads `bytes` in the format `F` as a profile from a source nothing vouches
/// for, for a fuzz target. It may not panic, and the two ways the library
/// offers agree: the text reads as a `RestrictedProfile` exactly where it
/// reads as a [`CageBuilder`] that [`RestrictedProfile::try_from`] admits, to
/// the same builder, and where it is refused for an operation, the refusal
/// names the operation the conversion names. An admitted profile writes back
/// in the format, and what it writes reads back as a restricted profile with
/// the same builder.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise<F: super::fuzzing::ProfileFormat>(bytes: &[u8]) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let read = F::read::<RestrictedProfile>(text);
    let builder = match F::read::<CageBuilder>(text) {
        Ok(builder) => builder,
        Err(refusal) => {
            assert!(
                read.is_err(),
                "read as restricted, refused as a builder: {refusal}"
            );
            return;
        }
    };
    let admitted = match (RestrictedProfile::try_from(builder), read) {
        (Ok(admitted), Ok(read)) => {
            assert_eq!(format!("{:?}", read.0), format!("{:?}", admitted.0));
            admitted
        }
        (Err(ConfigError::ProfileOperationForbidden { operation }), Err(refusal)) => {
            assert!(refusal.contains(operation), "{operation}: {refusal}");
            return;
        }
        (converted, read) => panic!("converted to {converted:?}, read as {read:?}"),
    };
    let written = F::write(&admitted.0).unwrap_or_else(|why| panic!("{admitted:?}: {why}"));
    let reread = F::read::<RestrictedProfile>(&written)
        .unwrap_or_else(|refusal| panic!("{written}\nrefused: {refusal}"));
    assert_eq!(
        format!("{:?}", reread.0),
        format!("{:?}", admitted.0),
        "{written}"
    );
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::limits::{Limit, Resource};
    #[cfg(feature = "hardening")]
    use crate::spec::fixture::{EXPECTED_PROFILE_KEYS, OTHER_FORM_PROFILES, profile_keys};

    /// Every operation the restricted policy refuses, in the order
    /// [`RestrictedProfile`]'s list names them: a profile that uses it, and the
    /// words the refusal names it in.
    const RESTRICTED_REFUSALS: &[(&str, &str)] = &[
        ("rootfs = \"/srv/rootfs\"\n", "a root filesystem (rootfs)"),
        (
            "[[mount]]\nkind = \"bind\"\nsource = \"/etc\"\ntarget = \"/host-etc\"\n",
            "a bind mount",
        ),
        (
            "[[mount]]\nkind = \"raw\"\ntarget = \"/raw\"\nsource = \"/dev/shm\"\n\
             fstype = \"tmpfs\"\nflags = 6\ndata = \"mode=0777\"\n",
            "a raw mount",
        ),
        (
            "[[mount]]\nkind = \"symlink\"\ntarget = \"/var/tmp/x.so\"\n\
             path = \"/etc/ld.so.preload\"\n",
            "a symbolic link",
        ),
        (
            "[[mount]]\nkind = \"hide-matching\"\ntarget = \"/usr\"\nnames = [\"*.pem\"]\n",
            "a hide by pattern",
        ),
        ("network = \"host\"\n", "host networking"),
        (
            "[overlay]\nlower = [\"/srv/base\"]\nupper = \"/var/tmp/upper\"\n\
             work = \"/var/tmp/work\"\n",
            "an overlay root",
        ),
        (
            "[[mount]]\nkind = \"overlay\"\ntarget = \"/work\"\nlower = [\"/srv/work\"]\n\
             upper = \"/var/tmp/upper\"\nwork = \"/var/tmp/work\"\n",
            "an overlay mount",
        ),
        ("host-rootfs = true\n", "the host's own root (host-rootfs)"),
        (
            "reveal = [\"/run\"]\n",
            "a path the host's root hides taken back (reveal)",
        ),
        (
            "managed-mounts = false\n",
            "the managed mounts turned off (managed-mounts = false)",
        ),
        (
            "mount-proc = false\n",
            "the managed /proc turned off (mount-proc = false)",
        ),
        (
            "mount-dev = false\n",
            "the managed /dev turned off (mount-dev = false)",
        ),
        (
            "mount-tmp = false\n",
            "the managed /tmp turned off (mount-tmp = false)",
        ),
        ("allow-vsock = true\n", "vsock (allow-vsock = true)"),
        (
            "mount-filter = false\n",
            "the mount filter turned off (mount-filter = false)",
        ),
        ("pid-namespace = false\n", "the host PID namespace"),
        (
            "[cgroup]\nparent = \"/sys/fs/cgroup/delegated\"\n",
            "a cgroup parent",
        ),
        (
            "[cgroup]\nrequired = false\npids-max = 64\n",
            "the cgroup limits waived without a parent (required = false)",
        ),
        (
            "[cgroup]\ncpu-weight = 101\n",
            "a processor weight above the default (cpu-weight above 100)",
        ),
        (
            "stop-with-caller = false\n",
            "the tie to the caller's lifetime (stop-with-caller)",
        ),
        (
            "stop-with-caller = true\n",
            "the tie to the caller's lifetime (stop-with-caller)",
        ),
        #[cfg(feature = "hardening")]
        (
            "[[hardening.landlock-fs]]\npath = \"/\"\naccess = \"rwx\"\n",
            "a Landlock filesystem grant (landlock-fs)",
        ),
        #[cfg(feature = "hardening")]
        (
            "[[hardening.landlock-net]]\nport = 443\naccess = \"c\"\n",
            "a Landlock network grant (landlock-net)",
        ),
        #[cfg(feature = "hardening")]
        (
            "[hardening]\nkeep-caps = [\"dac-override\"]\n",
            "a kept capability set (keep-caps)",
        ),
        #[cfg(feature = "hardening")]
        (
            "[hardening]\nresolve-unix = false\n",
            "the unix-socket restriction turned off (resolve-unix = false)",
        ),
    ];

    /// The restricted policy refuses each operation its list names, both where
    /// a `RestrictedProfile` is deserialized and where a builder is converted,
    /// and names it in the list's words.
    #[test]
    fn a_restricted_profile_refuses_each_operation_its_list_names() {
        for (profile, operation) in RESTRICTED_REFUSALS {
            let err = toml::from_str::<RestrictedProfile>(profile).unwrap_err();
            assert!(err.to_string().contains(operation), "{profile}\ngot: {err}");
            let builder: CageBuilder = toml::from_str(profile).expect("a trusted load accepts it");
            match RestrictedProfile::try_from(builder) {
                Err(ConfigError::ProfileOperationForbidden { operation: named }) => {
                    assert_eq!(named, *operation, "{profile}");
                }
                other => panic!("{profile}: expected the refusal, got {other:?}"),
            }
        }
    }

    /// Profiles that between them carry every key of the profile format at a
    /// value the restricted policy admits, where it admits one. Only the keys
    /// the list refuses outright are missing.
    #[cfg(feature = "hardening")]
    const RESTRICTED_ADMITTED: [&str; 2] = [
        r#"
read-only-rootfs = true
noexec-writable = true
command = "/bin/sh"
args = ["-c", "true"]
network = "none"
hostname = "builder"
workdir = "/build"
stdin = "null"
stdout = "inherit"
stderr = "null"
managed-mounts = true
mount-proc = true
mount-dev = true
mount-tmp = true
tmp-size = 268435456
shm-size = 67108864
resolv-conf = false
base-env = false
path-lookup = true
present-as = "1000:1000"
run-as = { uid = 1000, gid = 1000, groups = [10, 20] }

[identity-map.ranges]
uid = [{ inside = 0, outside = 100000, count = 65536 }]
gid = [{ inside = 0, outside = 100000, count = 65536 }]

[cgroup]
required = true
memory-max = 536870912
memory-swap-max = 0
pids-max = 64
cpu-max = { quota = 50000, period = 100000 }
cpu-weight = 100

[rlimit]
address-space = "unlimited"
core-dump = 0
cpu-time = { soft = 10, hard = "unlimited" }
data = "unlimited"
file-size = "unlimited"
locked-memory = 65536
open-files = 1024
pending-signals = 64
processes = 64
stack = 8388608

[env]
PATH = "/usr/bin"

[[mount]]
kind = "hide"
target = "/home/user/.ssh"

[[mount]]
kind = "read-only"
target = "/work/.git/hooks"

[hardening]
seccomp = "curated"
landlock-scope = ["signal"]
resolve-unix = true
seccomp-reports = true
"#,
        "empty-rootfs = true\nnameservers = [\"10.0.2.3\"]\nresolver-wait = 60\n",
    ];

    /// Every key of the profile format is either one a profile the restricted
    /// policy refuses carries or one a profile it admits carries, so a key
    /// added to the format is classified here as the policy classifies it,
    /// and a refusal the list does not name fails an admitted profile.
    #[cfg(feature = "hardening")]
    #[test]
    fn every_profile_key_is_one_the_restricted_policy_refuses_or_admits() {
        let admitted = RESTRICTED_ADMITTED
            .into_iter()
            .chain(OTHER_FORM_PROFILES[..2].iter().copied());
        for profile in admitted.clone() {
            toml::from_str::<RestrictedProfile>(profile)
                .unwrap_or_else(|err| panic!("{profile}\nrefused: {err}"));
        }
        let mut keys: Vec<String> = RESTRICTED_REFUSALS
            .iter()
            .map(|(profile, _)| *profile)
            .chain(admitted)
            .flat_map(|profile| {
                let builder: CageBuilder = toml::from_str(profile).expect("the profile parses");
                profile_keys(&toml::to_string(&builder).expect("the builder serializes"))
            })
            .collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys, EXPECTED_PROFILE_KEYS);
    }

    #[test]
    fn a_restricted_profile_accepts_resource_limits() {
        // A limit is set on the command process and can only narrow what the
        // caller already had, so it reaches nothing an untrusted profile is
        // kept away from.
        let restricted: RestrictedProfile = toml::from_str("[rlimit]\nprocesses = 64\n").unwrap();
        assert_eq!(
            restricted.into_builder().get_rlimits().collect::<Vec<_>>(),
            [(Resource::Processes, Limit::of(64), Limit::of(64))],
        );
    }

    #[test]
    fn a_restricted_profile_accepts_a_host_mapping_free_profile() {
        // The sandbox-shaping fields are all permitted; only host-mapping
        // operations are forbidden. The root is the consumer's to give.
        let profile = "command = \"/bin/sh\"\nnetwork = \"isolated\"\nworkdir = \"/work\"\n";
        let restricted: RestrictedProfile = toml::from_str(profile).unwrap();
        let builder = restricted.into_builder();
        assert!(builder.rootfs.is_none());
        assert_eq!(builder.command.as_deref(), Some(Path::new("/bin/sh")));
        let builder = builder.rootfs("/srv/rootfs/alpine");
        assert_eq!(
            builder.rootfs.as_deref(),
            Some(Path::new("/srv/rootfs/alpine"))
        );
    }

    /// What a restricted profile states reaches an error, and the label a setup
    /// error names its subject by, with its control characters escaped: the
    /// profile is loaded under the policy because nothing vouches for it.
    #[test]
    fn a_restricted_profile_s_values_are_named_escaped() {
        use ferroday_cage_testkit::hostile::{TEXT, assert_escaped};

        // TOML carries a control character only as an escape, which the
        // value's own rendering writes.
        let quoted = |value: String| toml::Value::String(value).to_string();
        let load = |profile: String| -> CageBuilder {
            toml::from_str::<RestrictedProfile>(&profile)
                .expect("the restricted policy admits it")
                .into_builder()
                .rootfs("/tmp")
        };
        let refused = |profile: String| {
            let err = load(profile).build().expect_err("the build refuses it");
            assert_escaped(&crate::ErrorChain::new(&err).to_string());
        };

        let sandbox = "command = \"/bin/sh\"\n";
        refused(format!(
            "{sandbox}workdir = {}\n",
            quoted(format!("work{TEXT}"))
        ));
        refused(format!(
            "{sandbox}[[mount]]\nkind = \"hide\"\ntarget = {}\n",
            quoted(format!("home{TEXT}")),
        ));
        refused(format!("command = {}\n", quoted(format!("bin/{TEXT}"))));

        // A path the build accepts is named in the label of the step it fails.
        let cage = load(format!(
            "{sandbox}[[mount]]\nkind = \"hide\"\ntarget = {}\n\n\
             [[mount]]\nkind = \"read-only\"\ntarget = {}\n",
            quoted(format!("/home/{TEXT}")),
            quoted(format!("/work/{TEXT}")),
        ))
        .build()
        .expect("both are paths a launch can act on");
        let labels = &cage.plan.op_labels;
        let named: Vec<&String> = labels
            .iter()
            .filter(|label| label.starts_with("hiding") || label.ends_with("made read-only"))
            .collect();
        assert_eq!(named.len(), 2, "{labels:?}");
        for label in named {
            assert_escaped(label);
        }
        let searched = load(format!(
            "command = \"sh\"\npath-lookup = true\n[env]\nPATH = {}\n",
            quoted(format!("/bin/{TEXT}")),
        ))
        .build()
        .expect("a PATH with an absolute entry");
        assert_escaped(&searched.plan.exec_label);
    }

    #[test]
    fn a_restricted_profile_accepts_an_empty_root() {
        // A tmpfs of the sandbox's own maps nothing of the host in.
        let profile = "empty-rootfs = true\ncommand = \"/bin/sh\"\n";
        let builder = toml::from_str::<RestrictedProfile>(profile)
            .expect("the restricted policy admits an empty root")
            .into_builder();
        assert!(builder.get_empty_rootfs());
        let inputs = builder.build().expect("a valid sandbox").resolved_inputs();
        assert!(matches!(inputs.root, crate::ResolvedRoot::Empty));
    }

    /// The host's whole tree is a host resource mapped in, and a path taken
    /// back from its hides would be honored by a consumer's own `host_rootfs`
    /// after loading. A hidden path and a read-only one only take away.
    #[test]
    fn a_restricted_profile_rejects_the_host_root_and_admits_hiding() {
        for (profile, operation) in [
            (
                "host-rootfs = true\ncommand = \"/bin/sh\"\n",
                "the host's own root (host-rootfs)",
            ),
            (
                "reveal = [\"/run\"]\ncommand = \"/bin/sh\"\n",
                "a path the host's root hides taken back (reveal)",
            ),
            #[cfg(feature = "hardening")]
            (
                "command = \"/bin/sh\"\n[hardening]\nresolve-unix = false\n",
                "the unix-socket restriction turned off (resolve-unix = false)",
            ),
        ] {
            let builder: CageBuilder = toml::from_str(profile).expect("a trusted load accepts it");
            match RestrictedProfile::try_from(builder) {
                Err(ConfigError::ProfileOperationForbidden { operation: named }) => {
                    assert_eq!(named, operation);
                }
                other => panic!("{profile}: {other:?}"),
            }
        }
        let profile = "empty-rootfs = true\ncommand = \"/bin/sh\"\n\
                       [[mount]]\nkind = \"hide\"\ntarget = \"/home\"\n\
                       [[mount]]\nkind = \"read-only\"\ntarget = \"/etc\"\n";
        let builder = toml::from_str::<RestrictedProfile>(profile)
            .expect("the restricted policy admits a hidden path and a read-only one")
            .into_builder();
        assert!(matches!(
            builder.get_mounts(),
            [Mount::Hide(_), Mount::ReadOnly(_)]
        ));
    }

    /// A link is made before any confinement applies, and on a plain rootfs it
    /// stays on the host, so a restricted profile carries none, whether it asks
    /// for an empty root or leaves the root to the consumer.
    #[test]
    fn a_restricted_profile_rejects_a_symbolic_link() {
        let link = "[[mount]]\nkind = \"symlink\"\ntarget = \"/var/tmp/x.so\"\n\
                    path = \"/etc/ld.so.preload\"\n";
        for root in ["", "empty-rootfs = true\n"] {
            let profile = format!("{root}command = \"/bin/sh\"\n{link}");
            let err = toml::from_str::<RestrictedProfile>(&profile).unwrap_err();
            assert!(err.to_string().contains("a symbolic link"), "{err}");

            let builder: CageBuilder = toml::from_str(&profile).expect("a trusted load accepts it");
            assert!(matches!(
                RestrictedProfile::try_from(builder),
                Err(ConfigError::ProfileOperationForbidden {
                    operation: "a symbolic link"
                })
            ));
        }
    }

    /// What only removes stays allowed: a seccomp policy, a full capability
    /// drop, and the Landlock scopes.
    #[cfg(feature = "hardening")]
    #[test]
    fn a_restricted_profile_accepts_the_hardening_that_only_removes() {
        use crate::hardening::LandlockScope;

        for hardening in [
            "drop-caps = true\n",
            "seccomp = \"curated\"\n",
            "landlock-scope = [\"signal\"]\n",
            "[hardening.seccomp]\ndeny = [\"ptrace\"]\n",
        ] {
            let profile = format!("[hardening]\n{hardening}");
            toml::from_str::<RestrictedProfile>(&profile)
                .unwrap_or_else(|err| panic!("{profile}\nrefused: {err}"));
        }

        let profile = "[hardening]\ndrop-caps = true\n\
                       landlock-scope = [\"signal\", \"abstract-unix-socket\"]\n\
                       seccomp = \"curated\"\n";
        let builder = toml::from_str::<RestrictedProfile>(profile)
            .expect("each of these only removes")
            .into_builder();
        assert_eq!(builder.get_keep_capabilities(), Some(&[][..]));
        assert_eq!(
            builder.get_landlock_scope().count(),
            LandlockScope::ALL.len()
        );
        assert!(builder.get_seccomp().is_some());
    }

    #[test]
    fn the_fuzz_targets_own_reading_holds_the_tests_profiles() {
        // The oracle over each profile the policy refuses, profiles it admits,
        // every key among them where the hardening is built, and text no
        // profile reads as, so that it is held to what the policy does as the
        // tests above are.
        use crate::spec::fuzzing::Toml;

        let refused = RESTRICTED_REFUSALS.iter().map(|(profile, _)| *profile);
        let admitted = ["empty-rootfs = true\ncommand = \"/bin/sh\"\n"];
        #[cfg(feature = "hardening")]
        let admitted = admitted
            .into_iter()
            .chain(RESTRICTED_ADMITTED)
            .chain(OTHER_FORM_PROFILES);
        let unread = ["rootfs = ", "[[mount]]\nkind = \"tunnel\"\n"];
        for profile in refused.chain(admitted).chain(unread) {
            exercise::<Toml>(profile.as_bytes());
        }
        exercise::<Toml>(b"rootfs = \"\xff\"\n");
    }
}
