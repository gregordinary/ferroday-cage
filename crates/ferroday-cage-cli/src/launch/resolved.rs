//! What `--print-resolved` prints in place of a launch: the inputs its build
//! resolves to, and the `[fcage]` table of what `fcage` adds around them.

use std::process::ExitCode;

use super::Launch;
use super::start::Launcher;
use crate::events::Fault;
use crate::exit::{Diagnostic, fail};
use crate::output;
use crate::profile::NETSTACK_TABLE;

impl<B: Launcher> Launch<B> {
    /// Builds the launch and prints the inputs it resolves to, as TOML, without
    /// starting it: `--print-resolved`.
    ///
    /// With `json`, the same document is printed as JSON: the inputs' tables are
    /// rendered through TOML's, so its keys are the TOML document's, and the
    /// `[fcage]` table is its `fcage` member.
    pub(super) fn print_resolved(self, json: bool) -> ExitCode {
        let around = self.around();
        let built = match self.builder.build() {
            Ok(built) => built,
            Err(error) => return fail(error),
        };
        if json {
            let mut document = match toml::Table::try_from(B::resolved_inputs(&built)) {
                Ok(document) => document,
                Err(err) => return fail(rendering(&err)),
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
            Err(err) => return fail(rendering(&err)),
        };
        output::print_stdout("the resolved inputs", |out| out.write_all(text.as_bytes()))
    }

    /// What `fcage` adds around the sandbox or the restriction, which the
    /// library's resolved inputs cannot record: the `[fcage]` table
    /// `--print-resolved` prints after them.
    ///
    /// The terminal, the timeout and the grace before the kill, the standard
    /// streams relayed through a pipe of `fcage`'s where they were judged, each
    /// forward's listener and target, and the network stack's settings, in a
    /// profile's `[netstack]` format, as a table of their own, its rules and
    /// publications among them.
    fn around(&self) -> toml::Table {
        let mut table = toml::Table::new();
        table.insert("terminal".to_string(), self.terminal.into());
        if let Some(timeout) = self.timeout {
            table.insert("timeout".to_string(), timeout.as_secs_f64().into());
            table.insert(
                "kill-after".to_string(),
                self.kill_after.as_secs_f64().into(),
            );
        }
        if let Some(judged) = &self.streams {
            let relayed: toml::value::Array =
                judged.relayed().iter().map(|&name| name.into()).collect();
            table.insert("relayed".to_string(), relayed.into());
        }
        let forwards: toml::value::Array = self
            .beside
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
        if let Some(stack) = &self.stack_settings
            && let Ok(toml::Value::Table(stack)) = toml::Value::try_from(stack)
        {
            table.insert(NETSTACK_TABLE.to_string(), stack.into());
        }
        table
    }
}

/// What a failure to render the resolved inputs says.
fn rendering(error: &toml::ser::Error) -> Diagnostic {
    Diagnostic(Fault::doing(
        "fcage",
        "cannot render the resolved inputs",
        error,
    ))
}
