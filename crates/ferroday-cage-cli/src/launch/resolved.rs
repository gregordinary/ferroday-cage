//! What `--print-resolved` prints in place of a launch: the inputs its build
//! resolves to, and the `[fcage]` table of what `fcage` adds around them.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use ferroday_cage::NetStackBuilder;

use super::start::Launcher;
use crate::exit::fail;
use crate::profile::NETSTACK_TABLE;
use crate::{forward, output};

/// Builds a launch and prints the inputs it resolves to, as TOML, without
/// starting it: `--print-resolved`.
///
/// With `json`, the same document is printed as JSON: the inputs' tables are
/// rendered through TOML's, so its keys are the TOML document's, and `around`
/// is its `fcage` member.
pub(super) fn print_resolved_inputs<B: Launcher>(
    builder: B,
    around: toml::Table,
    json: bool,
) -> ExitCode {
    let built = match builder.build() {
        Ok(built) => built,
        Err(error) => return fail(error),
    };
    if json {
        let mut document = match toml::Table::try_from(B::resolved_inputs(&built)) {
            Ok(document) => document,
            Err(err) => return fail(format!("cannot render the resolved inputs: {err}")),
        };
        document.insert("fcage".to_string(), around.into());
        return output::print_json("the resolved inputs", &document);
    }
    let mut fcage = toml::Table::new();
    fcage.insert("fcage".to_string(), around.into());
    let rendered = toml::to_string(&B::resolved_inputs(&built))
        .and_then(|inputs| Ok(format!("{inputs}\n{}", toml::to_string(&fcage)?)));
    let text = match rendered {
        Ok(text) => text,
        Err(err) => return fail(format!("cannot render the resolved inputs: {err}")),
    };
    output::print_stdout("the resolved inputs", |out| out.write_all(text.as_bytes()))
}

/// What `fcage` adds around the sandbox or the restriction a run builds,
/// which the library's resolved inputs cannot record: `--print-resolved`
/// prints it as an `[fcage]` table after them.
pub(super) struct Around<'a> {
    pub(super) terminal: bool,
    pub(super) timeout: Option<Duration>,
    pub(super) kill_after: Duration,
    /// The standard streams relayed through a pipe of `fcage`'s, where they
    /// were judged: a terminal of the sandbox's own replaces all three.
    pub(super) relayed: Option<Vec<&'static str>>,
    pub(super) forwards: &'a [(SocketAddr, forward::Target)],
    /// The network stack's settings, in a profile's `[netstack]` format.
    pub(super) stack: Option<&'a NetStackBuilder>,
}

impl Around<'_> {
    /// The `[fcage]` table: the terminal, the timeout and the grace before
    /// the kill, the relayed streams, each forward's listener and target, and
    /// the network stack's settings as a table of their own, its rules and
    /// publications among them.
    pub(super) fn table(&self) -> toml::Table {
        let mut table = toml::Table::new();
        table.insert("terminal".to_string(), self.terminal.into());
        if let Some(timeout) = self.timeout {
            table.insert("timeout".to_string(), timeout.as_secs_f64().into());
            table.insert(
                "kill-after".to_string(),
                self.kill_after.as_secs_f64().into(),
            );
        }
        if let Some(relayed) = &self.relayed {
            let relayed: toml::value::Array = relayed.iter().map(|&name| name.into()).collect();
            table.insert("relayed".to_string(), relayed.into());
        }
        let forwards: toml::value::Array = self
            .forwards
            .iter()
            .map(|(listen, target)| {
                let mut forward = toml::Table::new();
                forward.insert("listen".to_string(), listen.to_string().into());
                forward.insert("target".to_string(), target.to_string().into());
                forward.into()
            })
            .collect();
        table.insert("forwards".to_string(), forwards.into());
        if let Some(stack) = self.stack
            && let Ok(toml::Value::Table(stack)) = toml::Value::try_from(stack)
        {
            table.insert(NETSTACK_TABLE.to_string(), stack.into());
        }
        table
    }
}
