//! The error building, attaching or running a network stack reports
//! ([`NetStackError`]).

use std::net::{IpAddr, SocketAddr};
use std::{fmt, io};

use super::policy::DestinationRule;

/// An error from building or running a network stack.
///
/// Never a [`crate::Error`]: the stack is an attachment to a sandbox, not
/// part of launching one, and its failures are its own. A failed
/// [`attach`](crate::netstack::NetStack::attach) leaves the pending launch
/// untouched — the caller may still proceed (without connectivity) or drop it.
#[derive(Debug)]
#[non_exhaustive]
pub enum NetStackError {
    /// A network cannot hold the stack's address plan, as
    /// [`GuestSubnetV4::new`](crate::GuestSubnetV4::new) and
    /// [`GuestSubnetV6::new`](crate::GuestSubnetV6::new) refuse it.
    #[non_exhaustive]
    PrefixInvalid {
        /// The network address as it was given.
        network: IpAddr,
        /// The prefix length as it was given.
        prefix_len: u8,
        /// What makes the pair unusable.
        reason: &'static str,
    },
    /// The MTU is below the minimum for the enabled protocols, or above what a
    /// tap interface takes.
    #[non_exhaustive]
    MtuInvalid {
        /// The MTU as it was given to the builder.
        mtu: u16,
        /// The minimum the enabled protocols require.
        minimum: u16,
        /// The most a tap interface takes.
        maximum: u16,
    },
    /// The interface name does not satisfy the kernel's rules.
    #[non_exhaustive]
    InterfaceNameInvalid {
        /// The name as it was given to the builder.
        name: String,
    },
    /// The configuration enables neither IPv4 nor IPv6.
    NoProtocols,
    /// A published port cannot be carried to the guest as configured.
    #[non_exhaustive]
    PublishInvalid {
        /// The host address the publication named.
        host: SocketAddr,
        /// The guest port the publication named.
        guest_port: u16,
        /// What makes the publication unusable.
        reason: &'static str,
    },
    /// The host listener for a published port could not be established:
    /// binding its address failed, most often because something else holds
    /// it.
    #[non_exhaustive]
    Publish {
        /// The host address the listener was to bind.
        host: SocketAddr,
        /// The underlying error.
        source: io::Error,
    },
    /// The sandbox shares the caller's network namespace, where a stack
    /// must not attach. Sandboxes built with
    /// [`Network::Host`](crate::Network::Host) are refused with this error.
    SharedNamespace,
    /// The sandbox carries a Landlock network grant the kernel cannot
    /// enforce, which the stack would carry the command's connections past.
    ///
    /// An attached stack gives the sandbox's network namespace outbound TCP,
    /// so a grant from `CageBuilder::landlock_net` is the only bound on the
    /// ports the command connects to through it. Network rights first appear
    /// in Landlock ABI 4. On an older kernel, or one without the LSM, the grant
    /// governs nothing, so the attachment is refused rather than made.
    #[non_exhaustive]
    LandlockNetUnenforceable {
        /// The kernel's supported Landlock ABI, or `None` when the LSM is
        /// absent.
        abi: Option<i32>,
    },
    /// The sandbox's network namespace could not be examined or joined.
    #[non_exhaustive]
    NamespaceJoin {
        /// The step that failed.
        which: &'static str,
        /// The underlying error, absent where the failure carried none.
        source: Option<io::Error>,
    },
    /// `/dev/net/tun` could not be opened.
    ///
    /// The tun device is compiled into every mainstream kernel but a host
    /// may omit the module or restrict the device node; the stack cannot
    /// run there.
    #[non_exhaustive]
    TapOpen {
        /// The underlying error.
        source: io::Error,
    },
    /// The tap interface could not be created.
    #[non_exhaustive]
    TapCreate {
        /// The interface name the creation was asked for.
        name: String,
        /// The underlying error.
        source: io::Error,
    },
    /// The tap interface was created but could not be configured.
    #[non_exhaustive]
    TapConfigure {
        /// The configuration step that failed.
        detail: &'static str,
        /// The underlying error.
        source: io::Error,
    },
    /// The tap was created and configured, but its descriptor could not be
    /// handed back to the caller.
    ///
    /// Distinct from [`TapConfigure`](NetStackError::TapConfigure): nothing is
    /// wrong with the interface, only with the handoff, and the tap is
    /// destroyed with the helper that made it.
    #[non_exhaustive]
    TapHandoff {
        /// The underlying error.
        source: io::Error,
    },
    /// The stack's helper process or pump thread could not be started.
    #[non_exhaustive]
    Spawn {
        /// The underlying error.
        source: io::Error,
    },
    /// The tap helper exited without delivering a result.
    ///
    /// The helper always reports an outcome — the tap descriptor or a typed
    /// failure — before it exits; silence means it was killed from outside
    /// or its result could not be read.
    HelperLost,
    /// The pump stopped on an error of its own machinery, reported by
    /// [`NetStackHandle::stop`].
    ///
    /// [`NetStackHandle::stop`]: crate::netstack::NetStackHandle::stop
    #[non_exhaustive]
    Pump {
        /// The operation the pump failed at.
        op: &'static str,
        /// The underlying error, absent where the pump stopped on something
        /// that was not a syscall failure.
        source: Option<io::Error>,
    },
    /// The pump panicked, reported by [`NetStackHandle::stop`].
    ///
    /// The panic is caught on the pump's own thread, so it ends the stack and
    /// nothing else: the sandbox runs on without connectivity, and the caller's
    /// process is unaffected.
    ///
    /// [`NetStackHandle::stop`]: crate::netstack::NetStackHandle::stop
    PumpPanicked,
    /// The resolver named for the stack's nameserver to ask cannot be asked;
    /// see [`NetStackBuilder::upstream`].
    ///
    /// [`NetStackBuilder::upstream`]: crate::netstack::NetStackBuilder::upstream
    #[non_exhaustive]
    UpstreamInvalid {
        /// The resolver as it was given to the builder.
        upstream: SocketAddr,
        /// What makes it unusable.
        reason: &'static str,
    },
    /// A destination rule given to [`NetStackBuilder::allow`],
    /// [`NetStackBuilder::deny`] or [`NetStackRequest::allow_rule`] cannot be
    /// used as it was given.
    ///
    /// [`NetStackRequest::allow_rule`]: crate::netstack::NetStackRequest::allow_rule
    /// [`NetStackBuilder::allow`]: crate::netstack::NetStackBuilder::allow
    /// [`NetStackBuilder::deny`]: crate::netstack::NetStackBuilder::deny
    #[non_exhaustive]
    RuleInvalid {
        /// The rule as it was given.
        rule: DestinationRule,
        /// What makes it unusable.
        reason: &'static str,
    },
    /// The host's own networks could not be read when the stack attached, or
    /// when [`NetStack::with_own_networks`](crate::NetStack::with_own_networks)
    /// asked for them, and a destination rule decides by them: an allow name
    /// rule, which admits no address on them, or an `@local` rule, which matches
    /// them. Under [`NetStackBuilder::ask`](crate::NetStackBuilder::ask) either
    /// can be allowed later, so they are read whatever the rules.
    ///
    /// They are asked of the kernel over rtnetlink, in the network namespace
    /// of the thread that asks. A rule would admit an address on a network left
    /// unread, so a reading that cannot take them all fails rather than leave
    /// one out. A service whose address families are
    /// restricted, as systemd's `RestrictAddressFamilies` restricts them, needs
    /// `AF_NETLINK` among them for such a rule.
    #[non_exhaustive]
    OwnNetworks {
        /// What the answer that was not read lists: the IPv4 or IPv6
        /// addresses or routes.
        what: &'static str,
        /// Why it was not read.
        reason: &'static str,
        /// The underlying error, absent where the failure carried none.
        source: Option<io::Error>,
    },
}

impl fmt::Display for NetStackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetStackError::PrefixInvalid {
                network,
                prefix_len,
                reason,
            } => write!(
                f,
                "the network {network}/{prefix_len} is unusable: {reason}"
            ),
            NetStackError::MtuInvalid {
                mtu,
                minimum,
                maximum,
            } => match mtu < minimum {
                true => write!(
                    f,
                    "the MTU {mtu} is below {minimum}, the minimum for the enabled protocols",
                ),
                false => write!(
                    f,
                    "the MTU {mtu} is above {maximum}, the most a tap interface takes",
                ),
            },
            NetStackError::InterfaceNameInvalid { name } => {
                write!(f, "{name:?} is not a valid interface name")
            }
            NetStackError::NoProtocols => {
                f.write_str("the configuration enables neither IPv4 nor IPv6")
            }
            NetStackError::PublishInvalid {
                host,
                guest_port,
                reason,
            } => write!(
                f,
                "cannot publish the guest's port {guest_port} on {host}: {reason}"
            ),
            NetStackError::Publish { host, .. } => {
                write!(
                    f,
                    "could not listen on {host} to publish a port of the sandbox"
                )
            }
            NetStackError::SharedNamespace => f.write_str(
                "the sandbox shares the caller's network namespace; a network stack \
                 attaches only to a private one",
            ),
            NetStackError::LandlockNetUnenforceable { abi } => match abi {
                Some(abi) => write!(
                    f,
                    "the sandbox's Landlock network grant needs Landlock ABI 4, and the kernel \
                     supports ABI {abi}; an attached network stack would carry its connections \
                     to every port"
                ),
                None => f.write_str(
                    "the sandbox requests a Landlock network grant, but the kernel offers no \
                     Landlock LSM to enforce it; an attached network stack would carry its \
                     connections to every port",
                ),
            },
            NetStackError::NamespaceJoin { which, .. } => write!(
                f,
                "could not join the sandbox's network namespace while {which}"
            ),
            NetStackError::TapOpen { .. } => f.write_str("could not open /dev/net/tun"),
            NetStackError::TapCreate { name, .. } => {
                write!(f, "could not create the tap interface {name:?}")
            }
            NetStackError::TapConfigure { detail, .. } => {
                write!(f, "could not configure the tap interface while {detail}")
            }
            NetStackError::TapHandoff { .. } => f.write_str(
                "could not send the tap descriptor back from the network stack's helper",
            ),
            NetStackError::Spawn { .. } => {
                f.write_str("could not start the network stack's helper or pump")
            }
            NetStackError::HelperLost => {
                f.write_str("the network stack's tap helper exited without delivering a result")
            }
            NetStackError::Pump { op, .. } => write!(f, "the network stack pump failed while {op}"),
            NetStackError::PumpPanicked => f.write_str(
                "the network stack pump panicked; the stack caught the panic and stopped \
                 serving the sandbox",
            ),
            NetStackError::UpstreamInvalid { upstream, reason } => {
                write!(f, "cannot ask {upstream} for the sandbox's DNS: {reason}")
            }
            NetStackError::RuleInvalid { rule, reason } => {
                write!(f, "cannot use the destination rule {rule}: {reason}")
            }
            NetStackError::OwnNetworks { what, reason, .. } => write!(
                f,
                "could not read the host's {what}, which the destination rules decide by: {reason}"
            ),
        }
    }
}

impl std::error::Error for NetStackError {
    /// The OS failure underneath, where there is one.
    ///
    /// The configuration refusals — an unusable prefix, an MTU outside its
    /// range, an invalid interface name, no protocols, an unusable
    /// publication, upstream or rule, a shared namespace, an unenforceable
    /// network grant — carry no inner error: nothing failed, the request was
    /// refused.
    /// [`HelperLost`](Self::HelperLost) carries none either: the helper's
    /// silence is the failure. Nor does [`PumpPanicked`](Self::PumpPanicked):
    /// the panic is the failure, and its message went to the panic hook.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NetStackError::NamespaceJoin { source, .. }
            | NetStackError::Pump { source, .. }
            | NetStackError::OwnNetworks { source, .. } => source
                .as_ref()
                .map(|source| source as &(dyn std::error::Error + 'static)),
            NetStackError::TapOpen { source }
            | NetStackError::TapCreate { source, .. }
            | NetStackError::TapConfigure { source, .. }
            | NetStackError::TapHandoff { source }
            | NetStackError::Publish { source, .. }
            | NetStackError::Spawn { source } => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::NetStack;

    #[test]
    fn an_interface_name_is_rendered_escaped() {
        // The kernel's alphabet for a name admits control characters, so a
        // name that failed to be created is named with them escaped.
        let hostile = &ferroday_cage_testkit::hostile::TEXT[..12];
        NetStack::builder()
            .interface(hostile)
            .build()
            .expect("a name the kernel accepts");
        let refused = NetStackError::TapCreate {
            name: hostile.to_string(),
            source: io::Error::from_raw_os_error(1),
        };
        ferroday_cage_testkit::hostile::assert_escaped(&refused.to_string());
    }
}
