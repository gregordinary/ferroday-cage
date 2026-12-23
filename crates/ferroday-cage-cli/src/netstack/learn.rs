//! `--netstack-learn`: the allow rules that admit what a run reached, learned
//! from the network stack's reports and written as a profile's `[netstack]`
//! table.
//!
//! The run is held to no allow rule, and the stack reads every flow for the
//! server it asks for. A flow's own name is the one last resolved to its
//! address, which can be another site's there, so the server is what a rule is
//! written from where the stack read one. What a replay of the run needs beside
//! it follows from what a name rule admits:
//!
//! - A name rule admits the lookup of its own name alone. A flow that asks for
//!   a server the stack did not resolve to its address went there through
//!   another name, which is listed too.
//! - A name rule admits an address the stack's nameserver resolved. A flow to
//!   one it did not is listed by address.
//! - A name rule admits TCP, and no local address: one in a private range, or on
//!   one of the host's own networks. A flow of datagrams, or to a local address,
//!   is listed by address, beside the name that resolves to it.
//!
//! What the list cannot say in a rule it says in a comment, a lookup that led to
//! no flow among it, and it admits nothing it does not list. An empty `allow` would: a stack with no rule
//! carries everything. So a run that reached nothing is written as a table that
//! denies every address and name.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use ferroday_cage::{
    DestinationRule, FlowAdmission, NetStack, NetStackBuilder, NetStackError, NetStackReport,
    Transport,
};
use rustix::fs::{AtFlags, Mode, OFlags};

use crate::events::Fault;
use crate::line::escaped;
use crate::session;

/// The most flows, looked-up names and servers a run is remembered by, taken
/// together. A command chooses all three, so without a bound it would choose
/// how much memory `fcage` holds.
const MOST_KEPT: usize = 65_536;

/// The most comments one rule is given.
const MOST_COMMENTS: usize = 3;

/// The most entries one of the list's notes names.
const MOST_NOTED: usize = 20;

/// `stack` as a run that learns attaches it: held to no allow rule, and
/// reading every flow for the server it asks for.
///
/// The builder only adds rules, so the allow list is left out of its serialized
/// form, which holds every other setting whatever the library adds.
pub(crate) fn unbounded(stack: &NetStackBuilder) -> Result<NetStackBuilder, Fault> {
    let refused = |error: &dyn std::fmt::Display| {
        Fault::plain(
            "fcage",
            format!("cannot set the network stack's allow rules aside: {error}"),
        )
    };
    let mut table = toml::Table::try_from(stack).map_err(|error| refused(&error))?;
    table.remove("allow");
    let stack: NetStackBuilder = table.try_into().map_err(|error| refused(&error))?;
    Ok(stack.report_servers(true))
}

/// Where a run writes what it learned, settled before the run starts.
///
/// The command may be able to write the directory, so the file is made there
/// only once the run is over, in the directory opened beforehand, where nothing
/// holds the name. A link the command left at it is refused rather than
/// followed.
pub(crate) struct LearnFile {
    /// The path, as `--netstack-learn` named it.
    path: PathBuf,
    /// The directory the path names the file in.
    directory: OwnedFd,
    /// The file's name there.
    name: OsString,
}

impl LearnFile {
    /// Opens the directory `path` names a file in, creating nothing, and
    /// refuses a path something holds. The file could be a profile its caller
    /// wrote by hand, the one this run loads among them.
    pub(crate) fn check(path: &Path) -> Result<LearnFile, Fault> {
        let doing = |error: &io::Error| {
            Fault::doing(
                "fcage",
                format_args!("--netstack-learn {}", path.display()),
                error,
            )
        };
        let Some((parent, name)) = session::place(path) else {
            return Err(Fault::plain(
                "fcage",
                format!(
                    "--netstack-learn {}: the path names no file",
                    path.display()
                ),
            ));
        };
        let directory = session::open_directory(parent).map_err(|error| doing(&error))?;
        match rustix::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => Ok(LearnFile {
                path: path.to_path_buf(),
                name: name.to_os_string(),
                directory,
            }),
            Ok(_) => Err(Fault::plain(
                "fcage",
                format!(
                    "--netstack-learn {}: the path exists; remove it, or name another",
                    path.display()
                ),
            )),
            Err(errno) => Err(doing(&errno.into())),
        }
    }

    /// The path, as `--netstack-learn` named it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Makes the file, holding `text`. One that cannot be written whole is
    /// removed: a table cut short could read as one with no rules. So is one the
    /// path does not lead to, where the command moved the directory and could
    /// leave a file of its own in the path's place.
    pub(crate) fn write(&self, text: &str) -> Result<(), Fault> {
        let written = || -> io::Result<()> {
            let mut file = File::from(rustix::fs::openat(
                &self.directory,
                &self.name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o666),
            )?);
            file.write_all(text.as_bytes())
                .and_then(|()| file.sync_all())
                .and_then(|()| self.leads_to(&file))
                .inspect_err(|_| {
                    let _ = rustix::fs::unlinkat(&self.directory, &self.name, AtFlags::empty());
                })
        };
        written().map_err(|error| {
            Fault::doing(
                "fcage",
                format_args!("writing what the run reached to {}", self.path.display()),
                &error,
            )
        })
    }
}

impl LearnFile {
    /// Fails unless the path leads to `file`.
    fn leads_to(&self, file: &File) -> io::Result<()> {
        let written = rustix::fs::fstat(file)?;
        let found = rustix::fs::lstat(&self.path);
        match found {
            Ok(found) if (found.st_dev, found.st_ino) == (written.st_dev, written.st_ino) => Ok(()),
            _ => Err(io::Error::other(
                "the directory was moved during the run, and the path leads elsewhere",
            )),
        }
    }
}

/// A flow, by its transport, the guest's end and its destination.
type FlowKey = (Transport, SocketAddr, SocketAddr);

/// What one flow the stack carried reached.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Reach {
    transport: Transport,
    destination: SocketAddr,
    /// The name last resolved to the destination's address.
    name: Option<String>,
    /// The servers the stack read the flow to ask for, a name or an address,
    /// and whether each is at the destination's address.
    servers: BTreeMap<String, bool>,
    /// Whether a deny rule refused a server the flow asked for.
    refused: bool,
}

/// Why a rule is listed. One the stack read a server for needs no comment, and
/// every other says what a reader should know of it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Why {
    /// A TCP flow asked for the server.
    Asked,
    /// A QUIC connection asked for the server.
    AskedOverUdp,
    /// A TCP flow to the name asked for its server by address.
    AskedByAddress,
    /// A TCP flow to the name asked for no server the stack read.
    Unread,
    /// The name led to a flow that asked for this server, which the stack did
    /// not resolve to its address.
    LedTo(String),
    /// The name resolved to an address the command sent datagrams to.
    LedToUdp,
    /// The address was reached with no name resolved to it, for this server
    /// where the flow named one.
    ByAddress(Option<String>),
    /// A flow to the address asked for this other one.
    ForAddress(String),
    /// The address is local, and this name resolves to it.
    Local(String),
    /// Datagrams went to the address, and this name resolves to it.
    Udp(String),
}

impl Why {
    /// What the list says beside the rule, or `None` where the rule says it.
    fn comment(&self) -> Option<String> {
        Some(match self {
            Why::Asked => return None,
            Why::AskedOverUdp => "Asked for over QUIC. A name rule admits TCP alone, which a \
                                  client falls back to."
                .to_string(),
            Why::AskedByAddress => "Asked for by its address, which others can share.".to_string(),
            Why::Unread => "No server was read on a flow to it, which a name rule can refuse. \
                            This is the name last resolved to the address, which others can \
                            share."
                .to_string(),
            Why::LedTo(server) => {
                format!("Resolved to an address that was then asked for {server}.")
            }
            Why::LedToUdp => {
                "For its lookup. The rule by address admits its datagrams.".to_string()
            }
            Why::ByAddress(None) => "Reached by address.".to_string(),
            Why::ByAddress(Some(server)) => {
                format!("Reached by address, and asked for {server}.")
            }
            Why::ForAddress(server) => {
                format!("Asked there for {server}, an address, which no name rule admits.")
            }
            Why::Local(name) => {
                format!("A local address of {name}, which no name rule admits.")
            }
            Why::Udp(name) => format!(
                "An address of {name}, over UDP, which no name rule admits. Other names can \
                 share it."
            ),
        })
    }
}

/// The rules a run's reports come to, and what no rule could be written for.
#[derive(Debug, Default)]
struct Rules {
    /// Each rule's text, those by name first, and why it is listed.
    listed: BTreeMap<(ByName, String), BTreeSet<Why>>,
    /// What a rule cannot name.
    unwritable: BTreeSet<String>,
    /// The names a rule is listed for, whose lookups it admits.
    names: BTreeSet<String>,
    /// The names the command looked up that none is.
    lookups: BTreeSet<String>,
    /// The flows a deny rule refused before any server was read.
    refused: BTreeSet<String>,
}

/// Whether a rule is by name or by address, in the order the list has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ByName {
    Name,
    Address,
}

impl Rules {
    /// Lists `name` on `port`.
    fn name(&mut self, name: &str, port: u16, why: Why) {
        self.names.insert(name.to_string());
        // With its trailing dot a name is never read as a transport, and the
        // rule is written back without one.
        self.rule(ByName::Name, &format!("{name}.:{port}"), name, why);
    }

    /// Lists `destination` over `transport`.
    fn address(&mut self, transport: Transport, destination: SocketAddr, why: Why) {
        let text = format!("{transport}:{destination}");
        self.rule(ByName::Address, &text, &text, why);
    }

    /// Lists the rule `text` spells, or notes that none can name `subject`.
    fn rule(&mut self, by: ByName, text: &str, subject: &str, why: Why) {
        match text.parse::<DestinationRule>() {
            Ok(rule) => {
                let whys = self.listed.entry((by, rule.to_string())).or_default();
                whys.insert(why);
            }
            Err(_) => {
                self.unwritable.insert(subject.to_string());
            }
        }
    }
}

/// Learns what a run reached, from the stack's reports as they come.
pub(crate) struct Learner {
    /// The run's stack held to `@local`, which forwards to a local address and
    /// no other. The host's own networks are read before the run starts.
    local: NetStack,
    /// The last flow at each key.
    flows: HashMap<FlowKey, Reach>,
    /// What the flows before them reached, once their keys were taken again.
    earlier: HashSet<Reach>,
    /// The names the command looked up, for records of any type.
    looked_up: BTreeSet<String>,
    /// How many flows, names and servers those hold.
    kept: usize,
    /// Whether something was left out for want of room.
    full: bool,
    /// How many reports the stack dropped.
    dropped: u64,
}

impl Learner {
    /// A learner for a run that attaches `stack`, which [`unbounded`] made.
    pub(crate) fn new(stack: &NetStackBuilder) -> Result<Learner, NetStackError> {
        let local = "@local".parse().expect("`@local` is a rule");
        Ok(Learner {
            local: stack.clone().allow(local).build()?.with_own_networks()?,
            flows: HashMap::new(),
            earlier: HashSet::new(),
            looked_up: BTreeSet::new(),
            kept: 0,
            full: false,
            dropped: 0,
        })
    }

    /// Takes one of the stack's reports.
    pub(crate) fn note(&mut self, report: &NetStackReport) {
        match report {
            // The mapped gateway ports are a grant of their own, which no
            // rule decides.
            NetStackReport::FlowAdmitted {
                admission: FlowAdmission::HostLoopback,
                ..
            } => {}
            NetStackReport::FlowAdmitted {
                transport,
                guest,
                destination,
                name,
                ..
            } => self.carried((*transport, *guest, *destination), name.as_deref()),
            NetStackReport::FlowRefused {
                transport,
                guest,
                destination,
                ..
            } => self.refused((*transport, *guest, *destination)),
            NetStackReport::ServerAsked {
                transport,
                guest,
                destination,
                server,
                resolved,
                ..
            } => self.asked((*transport, *guest, *destination), server, *resolved),
            NetStackReport::QuestionRelayed { name, .. } => self.asked_about(name),
            _ => {}
        }
    }

    /// Takes how many reports the stack dropped, which it says once stopped.
    pub(crate) fn missed(&mut self, dropped: u64) {
        self.dropped = dropped;
    }

    /// Whether there is room to keep one thing more, counting it where there
    /// is.
    fn room(&mut self) -> bool {
        let room = self.kept < MOST_KEPT;
        match room {
            true => self.kept += 1,
            false => self.full = true,
        }
        room
    }

    /// The stack carries the flow at `key`, to an address `name` was last
    /// resolved to.
    fn carried(&mut self, key: FlowKey, name: Option<&str>) {
        // The key is a flow's that has ended, where one held it: its guest's
        // port is in use again.
        if let Some(ended) = self.flows.remove(&key) {
            let held = 1 + ended.servers.len();
            if !self.earlier.insert(ended) {
                self.kept -= held;
            }
        }
        if self.room() {
            let (transport, _, destination) = key;
            self.flows.insert(
                key,
                Reach {
                    transport,
                    destination,
                    name: name.map(str::to_owned),
                    servers: BTreeMap::new(),
                    refused: false,
                },
            );
        }
    }

    /// A deny rule refuses the flow at `key`. One the stack never carried is
    /// not kept, and reached nothing.
    fn refused(&mut self, key: FlowKey) {
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.refused = true;
        }
    }

    /// The flow at `key` asks for `server`, which is at the flow's address where
    /// `resolved` says so.
    fn asked(&mut self, key: FlowKey, server: &str, resolved: bool) {
        let known = |flow: &Reach| flow.servers.contains_key(server);
        // A flow that is not kept is the gateway's, or one whose own report was
        // lost, which the list is incomplete for already.
        if self.flows.get(&key).is_none_or(known) || !self.room() {
            return;
        }
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.servers.insert(server.to_string(), resolved);
        }
    }

    /// The command looks `name` up.
    fn asked_about(&mut self, name: &str) {
        if !self.looked_up.contains(name) && self.room() {
            self.looked_up.insert(name.to_string());
        }
    }

    /// The rules that admit what the run reached.
    fn rules(&self) -> Rules {
        let mut rules = Rules::default();
        for reach in self.flows.values().chain(&self.earlier) {
            self.list(reach, &mut rules);
        }
        rules.lookups = self.looked_up.difference(&rules.names).cloned().collect();
        rules
    }

    /// Lists in `rules` what admits `reach`.
    fn list(&self, reach: &Reach, rules: &mut Rules) {
        let Reach {
            transport,
            destination,
            name,
            servers,
            refused,
        } = reach;
        let (transport, destination) = (*transport, *destination);
        let port = destination.port();
        // Every server read on the flow was refused, and what the stack carried
        // ahead of it, if anything, is not known.
        if *refused && servers.is_empty() {
            let name = name.as_ref().map(|name| format!(" ({name})"));
            let name = name.unwrap_or_default();
            rules
                .refused
                .insert(format!("{transport}:{destination}{name}"));
            return;
        }
        let Some(name) = name else {
            if servers.is_empty() {
                rules.address(transport, destination, Why::ByAddress(None));
            }
            for server in servers.keys() {
                let server = Some(server.clone());
                rules.address(transport, destination, Why::ByAddress(server));
            }
            return;
        };
        if servers.is_empty() {
            if transport == Transport::Tcp {
                rules.name(name, port, Why::Unread);
            } else {
                rules.name(name, port, Why::LedToUdp);
                rules.address(transport, destination, Why::Udp(name.clone()));
                return;
            }
        }
        for (server, resolved) in servers {
            // An HTTP host can be an address. A name rule admits the flow's own,
            // and no other.
            if server.parse::<IpAddr>().is_ok() {
                if *resolved {
                    rules.name(name, port, Why::AskedByAddress);
                } else {
                    rules.address(transport, destination, Why::ForAddress(server.clone()));
                    rules.name(name, port, Why::LedTo(server.clone()));
                }
                continue;
            }
            let why = match transport {
                Transport::Tcp => Why::Asked,
                _ => Why::AskedOverUdp,
            };
            rules.name(server, port, why);
            if !resolved && server != name {
                rules.name(name, port, Why::LedTo(server.clone()));
            }
        }
        if self.local.forwards(transport, destination) {
            rules.address(transport, destination, Why::Local(name.clone()));
        }
    }

    /// What the run learned, `stopped` saying whether the stack ran until it
    /// was stopped.
    pub(crate) fn learned(&self, stopped: bool) -> Learned {
        let rules = self.rules();
        let mut missing = Vec::new();
        if self.dropped > 0 {
            missing.push(format!(
                "the network stack dropped {} of its reports",
                self.dropped
            ));
        }
        if self.full {
            missing.push(format!(
                "the run made more than the {MOST_KEPT} flows, lookups and servers fcage keeps"
            ));
        }
        if !stopped {
            missing.push("the network stack did not stop cleanly".to_string());
        }
        if let Some(first) = rules.unwritable.first() {
            missing.push(match rules.unwritable.len() - 1 {
                0 => format!("no rule can name {first}"),
                more => format!("no rule can name {first}, nor {more} more"),
            });
        }
        Learned {
            text: table(&rules, &missing),
            missing,
        }
    }
}

/// What a run learned.
pub(crate) struct Learned {
    /// The `[netstack]` table, as a TOML document.
    pub(crate) text: String,
    /// Why the table leaves out something the run reached, one reason each, or
    /// none where it leaves out nothing.
    pub(crate) missing: Vec<String>,
}

/// What every list opens with.
const PREAMBLE: &str = "\
# What a command reached through the network stack, as the allow rules that
# admit it, written by fcage --netstack-learn.
#
# The run was held to no allow rule, so this lists what the command asked for,
# wanted or not. Read each rule before using it. A rule admits one name or
# address on one port, and a comment says where a rule was not read from a
# server the command asked for.
";

/// `rules` as a `[netstack]` table, which says what is `missing` from it.
fn table(rules: &Rules, missing: &[String]) -> String {
    let mut text = PREAMBLE.to_string();
    // Every value a comment quotes is held to one line, so none begins a line
    // of the table's.
    for reason in missing {
        let _ = writeln!(text, "#\n# INCOMPLETE: {}.", escaped(reason));
    }
    let notes = [
        (
            &rules.lookups,
            "Looked up, and led to no rule here. A run held to this list is refused\n\
             # each lookup:",
        ),
        (
            &rules.refused,
            "Refused by a deny rule for what was asked for there, and not listed. What\n\
             # was sent ahead of that can have been carried:",
        ),
    ];
    for (noted, about) in notes.iter().filter(|(noted, _)| !noted.is_empty()) {
        let _ = writeln!(text, "#\n# {about}");
        for entry in noted.iter().take(MOST_NOTED) {
            let _ = writeln!(text, "#   {}", escaped(entry));
        }
        if noted.len() > MOST_NOTED {
            let _ = writeln!(text, "#   and {} more", noted.len() - MOST_NOTED);
        }
    }
    text.push_str("\n[netstack]\n");
    if rules.listed.is_empty() {
        // An empty `allow` is a stack with no rules, which carries everything.
        text.push_str(
            "# The list is empty, so this refuses everything. A command that needs no\n\
             # network needs no --netstack.\n\
             deny = [\"*\", \"0.0.0.0/0\", \"::/0\"]\n",
        );
        return text;
    }
    text.push_str("allow = [\n");
    for ((_, rule), whys) in &rules.listed {
        if !whys.contains(&Why::Asked) {
            for comment in whys.iter().filter_map(Why::comment).take(MOST_COMMENTS) {
                let _ = writeln!(text, "    # {}", escaped(&comment));
            }
            if whys.len() > MOST_COMMENTS {
                let _ = writeln!(
                    text,
                    "    # And {} more like it.",
                    whys.len() - MOST_COMMENTS
                );
            }
        }
        let _ = writeln!(text, "    {},", toml::Value::from(rule.as_str()));
    }
    text.push_str("]\n");
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(transport: Transport, port: u16, destination: &str) -> FlowKey {
        let guest = SocketAddr::from(([10, 0, 2, 15], port));
        (
            transport,
            guest,
            destination.parse().expect("a destination"),
        )
    }

    fn tcp(port: u16, destination: &str) -> FlowKey {
        key(Transport::Tcp, port, destination)
    }

    fn learner() -> Learner {
        let stack = unbounded(&NetStackBuilder::default()).expect("the defaults");
        Learner::new(&stack).expect("a stack")
    }

    /// The `[netstack]` table of what `learner` learned, as a profile's reader
    /// takes it.
    fn read_back(learned: &Learned) -> NetStackBuilder {
        let mut document: toml::Table = learned.text.parse().expect("a TOML document");
        let table = document.remove("netstack").expect("a [netstack] table");
        table.try_into().expect("the stack's format")
    }

    /// The allow rules `learner` lists, in order, with nothing left out.
    fn listed(learner: &Learner) -> Vec<String> {
        let learned = learner.learned(true);
        assert_eq!(learned.missing, Vec::<String>::new());
        let stack = read_back(&learned);
        let rules = stack.get_allow().iter().map(ToString::to_string).collect();
        stack.build().expect("a stack takes the rules learned");
        rules
    }

    /// The comments above `rule` in what `learner` learned.
    fn comments(learner: &Learner, rule: &str) -> Vec<String> {
        let text = learner.learned(true).text;
        let quoted = format!("\"{rule}\",");
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let at = lines.iter().position(|line| *line == quoted);
        let above = &lines[..at.unwrap_or_else(|| panic!("{rule} is not listed: {text}"))];
        let mut comments: Vec<String> = above
            .iter()
            .rev()
            .map_while(|line| line.strip_prefix("# "))
            .map(str::to_string)
            .collect();
        comments.reverse();
        comments
    }

    #[test]
    fn a_flow_is_listed_by_the_server_it_asked_for_and_not_the_name_at_its_address() {
        let mut learner = learner();
        for name in ["files.example", "index.example"] {
            learner.asked_about(name);
        }
        // Both names share the address, and the one resolved last names every
        // flow to it.
        for (port, server) in [(40001, "files.example"), (40002, "index.example")] {
            learner.carried(tcp(port, "198.51.100.7:443"), Some("index.example"));
            learner.asked(tcp(port, "198.51.100.7:443"), server, true);
        }
        assert_eq!(listed(&learner), ["files.example:443", "index.example:443"]);
        assert_eq!(
            comments(&learner, "files.example:443"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_name_that_led_to_another_server_is_listed_beside_it() {
        // A proxy is asked for a server, which the command can look up too, and
        // finds at another address.
        let mut learner = learner();
        learner.asked_about("files.example");
        learner.asked_about("proxy.example");
        let flow = tcp(40001, "198.51.100.7:3128");
        learner.carried(flow, Some("proxy.example"));
        learner.asked(flow, "files.example", false);
        assert_eq!(
            listed(&learner),
            ["files.example:3128", "proxy.example:3128"]
        );
        let said = comments(&learner, "proxy.example:3128");
        assert!(said[0].contains("asked for files.example"), "{said:?}");
    }

    #[test]
    fn a_flow_that_asked_for_nothing_is_listed_by_its_name_with_a_comment() {
        let mut learner = learner();
        learner.carried(tcp(40001, "198.51.100.7:22"), Some("git.example"));
        assert_eq!(listed(&learner), ["git.example:22"]);
        let said = comments(&learner, "git.example:22");
        assert!(said[0].starts_with("No server was read"), "{said:?}");
        // One flow that did ask is reason enough, and leaves nothing to say.
        learner.carried(tcp(40002, "198.51.100.7:22"), Some("git.example"));
        learner.asked(tcp(40002, "198.51.100.7:22"), "git.example", true);
        assert_eq!(comments(&learner, "git.example:22"), Vec::<String>::new());
    }

    #[test]
    fn what_no_name_rule_admits_is_listed_by_address() {
        let mut learner = learner();
        learner.carried(tcp(40001, "198.51.100.7:443"), None);
        learner.asked(tcp(40001, "198.51.100.7:443"), "literal.example", false);
        learner.carried(tcp(40002, "[2001:db8::7]:80"), None);
        learner.carried(
            key(Transport::Udp, 40003, "198.51.100.8:123"),
            Some("time.example"),
        );
        learner.carried(tcp(40004, "10.9.8.7:80"), Some("mirror.example"));
        learner.asked(tcp(40004, "10.9.8.7:80"), "mirror.example", true);
        // A request can name its host by address, the one it went to, which a
        // name rule admits, or behind a proxy another.
        learner.carried(tcp(40005, "198.51.100.9:80"), Some("web.example"));
        learner.asked(tcp(40005, "198.51.100.9:80"), "198.51.100.9", true);
        learner.carried(tcp(40006, "198.51.100.10:3128"), Some("proxy.example"));
        learner.asked(tcp(40006, "198.51.100.10:3128"), "203.0.113.5", false);
        assert_eq!(
            listed(&learner),
            [
                // Each name whose lookup the flows rest on, and then the flows.
                "mirror.example:80",
                "proxy.example:3128",
                "time.example:123",
                "web.example:80",
                "tcp:10.9.8.7:80",
                "tcp:198.51.100.10:3128",
                "tcp:198.51.100.7:443",
                "tcp:[2001:db8::7]:80",
                "udp:198.51.100.8:123",
            ]
        );
        let said = comments(&learner, "tcp:10.9.8.7:80");
        assert!(
            said[0].contains("local address of mirror.example"),
            "{said:?}"
        );
        let said = comments(&learner, "tcp:198.51.100.7:443");
        assert!(said[0].contains("asked for literal.example"), "{said:?}");

        let stack = read_back(&learner.learned(true)).build().expect("a stack");
        let forwards = |transport, to: &str| stack.forwards(transport, to.parse().unwrap());
        assert!(forwards(Transport::Tcp, "10.9.8.7:80"));
        assert!(forwards(Transport::Udp, "198.51.100.8:123"));
        assert!(!forwards(Transport::Tcp, "198.51.100.8:123"));
        assert!(!forwards(Transport::Tcp, "10.9.8.7:443"));
    }

    #[test]
    fn a_server_asked_for_over_quic_is_listed_by_name_alone() {
        let mut learner = learner();
        let flow = key(Transport::Udp, 40001, "198.51.100.7:443");
        learner.carried(flow, Some("web.example"));
        learner.asked(flow, "web.example", true);
        assert_eq!(listed(&learner), ["web.example:443"]);
        let said = comments(&learner, "web.example:443");
        assert!(said[0].contains("QUIC"), "{said:?}");
    }

    #[test]
    fn what_a_deny_rule_refused_is_not_listed() {
        let mut learner = learner();
        let refused = tcp(40001, "198.51.100.7:443");
        learner.carried(refused, Some("bad.example"));
        learner.refused(refused);
        // A connection's first request was admitted, and its second refused.
        let later = tcp(40002, "198.51.100.7:80");
        learner.carried(later, Some("bad.example"));
        learner.asked(later, "good.example", true);
        learner.refused(later);
        // One refused as it was opened was never carried.
        learner.refused(tcp(40003, "198.51.100.9:443"));
        assert_eq!(listed(&learner), ["good.example:80"]);
        // The first can have carried something, so the file names it.
        let text = learner.learned(true).text;
        assert!(
            text.contains("\n#   tcp:198.51.100.7:443 (bad.example)\n"),
            "{text}"
        );
        assert!(!text.contains("198.51.100.9"), "{text}");
    }

    #[test]
    fn a_port_taken_again_keeps_what_its_last_flow_reached() {
        let mut learner = learner();
        for name in ["one.example", "two.example"] {
            learner.asked_about(name);
        }
        let flow = tcp(40001, "198.51.100.7:443");
        for server in ["one.example", "two.example", "one.example"] {
            learner.carried(flow, Some("one.example"));
            learner.asked(flow, server, true);
        }
        // A third time around, the first is held twice over, and counted once.
        learner.carried(flow, Some("one.example"));
        assert_eq!(learner.kept, 2 + 2 * 2 + 1);
        assert_eq!(listed(&learner), ["one.example:443", "two.example:443"]);
    }

    #[test]
    fn a_run_that_reached_nothing_is_written_as_a_table_that_refuses_everything() {
        // `allow = []` would carry everything.
        let stack = read_back(&learner().learned(true));
        assert!(stack.get_allow().is_empty());
        let stack = stack.build().expect("a stack");
        for destination in ["198.51.100.7:443", "10.9.8.7:80", "[2001:db8::7]:443"] {
            for transport in [Transport::Tcp, Transport::Udp] {
                let destination = destination.parse().unwrap();
                assert!(!stack.forwards(transport, destination), "{destination}");
            }
        }
    }

    #[test]
    fn a_list_that_leaves_something_out_says_so() {
        let missing = |learner: &Learner, stopped| {
            let learned = learner.learned(stopped);
            for reason in &learned.missing {
                let marked = format!("# INCOMPLETE: {reason}.");
                assert!(learned.text.contains(&marked), "{}", learned.text);
            }
            // It is still a table a profile's reader takes.
            read_back(&learned);
            learned.missing.join("; ")
        };
        let mut dropped = learner();
        dropped.missed(3);
        assert!(missing(&dropped, true).contains("dropped 3 of its reports"));
        assert!(missing(&learner(), false).contains("did not stop cleanly"));

        // No rule spells a name a resolver may take for an address, or one with
        // a byte no host name holds.
        let mut unnamed = learner();
        unnamed.carried(tcp(40001, "198.51.100.7:80"), Some("host.127"));
        unnamed.carried(tcp(40002, "198.51.100.8:80"), Some("a\\010b.example"));
        let said = missing(&unnamed, true);
        assert!(
            said.contains("no rule can name a\\010b.example, nor 1 more"),
            "{said}"
        );

        let mut full = learner();
        for index in 0..=MOST_KEPT {
            full.asked_about(&format!("n{index}.example"));
        }
        assert_eq!(full.kept, MOST_KEPT);
        assert!(missing(&full, true).contains("than the 65536 flows"));
    }

    #[test]
    fn a_rule_has_a_few_comments_and_says_how_many_more_there_are() {
        let mut learner = learner();
        let flow = tcp(40001, "198.51.100.7:443");
        learner.carried(flow, None);
        for index in 0..MOST_COMMENTS {
            learner.asked(flow, &format!("n{index}.example"), false);
        }
        let said = comments(&learner, "tcp:198.51.100.7:443");
        assert_eq!(said.len(), MOST_COMMENTS, "{said:?}");
        for index in 0..2 {
            learner.asked(flow, &format!("more{index}.example"), false);
        }
        let said = comments(&learner, "tcp:198.51.100.7:443");
        assert_eq!(said.len(), MOST_COMMENTS + 1, "{said:?}");
        assert_eq!(said[MOST_COMMENTS], "And 2 more like it.");
    }

    #[test]
    fn a_lookup_no_rule_admits_is_noted() {
        let mut learner = learner();
        for index in 0..MOST_NOTED {
            learner.asked_about(&format!("n{index}.example"));
        }
        learner.asked_about("web.example");
        let flow = tcp(40001, "198.51.100.7:443");
        learner.carried(flow, Some("web.example"));
        learner.asked(flow, "web.example", true);
        assert_eq!(listed(&learner), ["web.example:443"]);
        let text = learner.learned(true).text;
        assert!(text.contains("\n#   n0.example\n"), "{text}");
        assert!(!text.contains("#   web.example"), "{text}");
        assert!(!text.contains(" more\n"), "{text}");
        learner.asked_about("one\nmore.example");
        let text = learner.learned(true).text;
        assert!(text.contains("\n#   and 1 more\n"), "{text}");
        // A name is one line of a comment, whatever it holds.
        let mut torn = Learner::new(&NetStackBuilder::default()).expect("a stack");
        torn.asked_about("a\n[netstack]");
        read_back(&torn.learned(true));
    }

    #[test]
    fn a_file_the_path_no_longer_leads_to_is_not_written() {
        let scratch = ferroday_cage_testkit::scratch::scratch_dir("learned-file-moved");
        let place = scratch.join("place");
        std::fs::create_dir(&place).expect("the directory is created");
        let path = place.join("learned.toml");
        let file = LearnFile::check(&path).expect("the path is free");
        // The command moves the directory, and leaves a file of its own at the
        // path.
        std::fs::rename(&place, scratch.join("moved")).expect("the directory moves");
        std::fs::create_dir(&place).expect("another is created");
        std::fs::write(&path, "forged").expect("the file is written");
        assert!(file.write("learned").is_err());
        assert!(!scratch.join("moved/learned.toml").exists());

        let path = scratch.join("learned.toml");
        let file = LearnFile::check(&path).expect("the path is free");
        assert!(file.write("learned").is_ok());
        assert_eq!(std::fs::read_to_string(&path).expect("the file"), "learned");
    }

    #[test]
    fn a_name_spelled_as_a_transport_is_listed_as_a_name() {
        let mut learner = learner();
        learner.carried(tcp(40001, "198.51.100.7:80"), Some("tcp"));
        assert_eq!(listed(&learner), ["tcp.:80"]);
    }

    #[test]
    fn a_run_that_learns_keeps_every_setting_but_the_allow_rules() {
        let stack = NetStackBuilder::default()
            .mtu(1400)
            .ipv6(false)
            .publish("127.0.0.1:8080".parse().unwrap(), 80)
            .allow("example.com:443".parse().unwrap())
            .deny("@local".parse().unwrap());
        let unbounded = unbounded(&stack).expect("the settings");
        assert!(unbounded.get_allow().is_empty());
        assert!(unbounded.get_report_servers());
        assert_eq!(unbounded.get_deny(), stack.get_deny());
        assert_eq!(unbounded.get_mtu(), 1400);
        assert!(!unbounded.get_ipv6());
        assert_eq!(unbounded.get_publications().count(), 1);
    }
}
