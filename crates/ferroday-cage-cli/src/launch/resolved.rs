//! What `--print-resolved` prints in place of a launch: the inputs its build
//! resolves to, and the `[fcage]` table of what `fcage` adds around them.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::PathBuf;
use std::process::ExitCode;

use ferroday_cage::{
    ResolvedCgroup, ResolvedHardening, ResolvedInputs, ResolvedMount, ResolvedRoot,
};
use serde_json::{Value, json};

use super::Launch;
use super::start::{Launcher, build};
use crate::events::{Bytes, Fault};
use crate::exit::{Diagnostic, fail};
use crate::output;
use crate::profile::NETSTACK_TABLE;

impl<B: Launcher> Launch<B> {
    /// Builds the launch and prints the inputs it resolves to, as TOML, without
    /// starting it: `--print-resolved`.
    ///
    /// With `json`, the same document is printed as JSON: the inputs' tables are
    /// rendered through TOML's, so its keys are the TOML document's, and the
    /// `[fcage]` table is its `fcage` member. A path or a value that is not
    /// UTF-8 is a [`Bytes`] there, as in every listing. TOML has no form for
    /// one, so the TOML document is refused, naming it.
    pub(super) fn print_resolved(self, json: bool) -> ExitCode {
        let around = self.around();
        let built = match build(self.builder) {
            Ok(built) => built,
            Err(failure) => return failure.report(),
        };
        let mut inputs = B::resolved_inputs(&built);
        let aside = PutAside::of(&mut inputs);
        if json {
            let mut document = match toml::Table::try_from(inputs) {
                Ok(document) => document,
                Err(err) => return fail(rendering(&err)),
            };
            document.insert("fcage".to_string(), around.into());
            return output::print_json("the resolved inputs", &aside.restored(document));
        }
        if let Some(bytes) = aside.0.first() {
            return fail(format_args!(
                "cannot render the resolved inputs as TOML, whose strings are UTF-8, which {:?} \
                 is not; --json writes it in base64",
                OsStr::from_bytes(bytes),
            ));
        }
        let mut fcage = toml::Table::new();
        fcage.insert("fcage".to_string(), around.into());
        let rendered = toml::to_string(&inputs)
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

/// The paths and values of a record of resolved inputs that are not UTF-8, put
/// aside for text that stands in for each while the record is rendered.
///
/// The record serializes a path as text, and TOML's data model, which both
/// forms are rendered through, has no byte string. The text standing in is
/// [`STANDS_IN`] and the place here of what it stands for. An environment
/// variable's name is not put aside: it is a key, which JSON holds only as a
/// string, so a record with such a name is refused in either form. So is one
/// holding a path in a part of the record this does not know.
#[derive(Default)]
struct PutAside(Vec<Vec<u8>>);

/// What text that stands in for a byte string begins with. No path, value or
/// host name holds a NUL, so nothing else in a record begins with one.
const STANDS_IN: &str = "\0";

impl PutAside {
    /// Puts aside what `inputs` holds that is not UTF-8.
    fn of(inputs: &mut ResolvedInputs) -> PutAside {
        let mut aside = PutAside::default();
        match &mut inputs.root {
            ResolvedRoot::Plain { path, .. } => aside.path(path),
            ResolvedRoot::Overlay {
                lower, upper, work, ..
            } => aside.layers(lower, upper, work),
            _ => {}
        }
        for (_, value) in &mut inputs.env {
            aside.value(value);
        }
        for mount in &mut inputs.mounts {
            aside.mount(mount);
        }
        aside.value(&mut inputs.hostname);
        if let Some(ResolvedCgroup::Applied { parent, .. }) = &mut inputs.cgroup {
            aside.path(parent);
        }
        if let ResolvedHardening::Applied { landlock_fs, .. } = &mut inputs.hardening {
            for grant in landlock_fs {
                aside.path(&mut grant.path);
            }
        }
        aside
    }

    fn mount(&mut self, mount: &mut ResolvedMount) {
        match mount {
            ResolvedMount::Tmpfs { target, .. }
            | ResolvedMount::Procfs { target, .. }
            | ResolvedMount::Devpts { target, .. }
            | ResolvedMount::Hide { target, .. }
            | ResolvedMount::ReadOnly { target, .. }
            | ResolvedMount::File { target, .. } => self.path(target),
            ResolvedMount::Bind { source, target, .. }
            | ResolvedMount::Symlink {
                path: source,
                target,
                ..
            } => {
                self.path(source);
                self.path(target);
            }
            ResolvedMount::Raw { source, target, .. } => {
                if let Some(source) = source {
                    self.path(source);
                }
                self.path(target);
            }
            ResolvedMount::Overlay {
                target,
                lower,
                upper,
                work,
                ..
            } => {
                self.path(target);
                self.layers(lower, upper, work);
            }
            _ => {}
        }
    }

    fn layers(&mut self, lower: &mut [PathBuf], upper: &mut PathBuf, work: &mut PathBuf) {
        for layer in lower {
            self.path(layer);
        }
        self.path(upper);
        self.path(work);
    }

    fn path(&mut self, path: &mut PathBuf) {
        let mut value = std::mem::take(path).into_os_string();
        self.value(&mut value);
        *path = value.into();
    }

    /// Puts `value` aside where it is not UTF-8.
    fn value(&mut self, value: &mut OsString) {
        if value.to_str().is_none() {
            let stands_in = format!("{STANDS_IN}{}", self.0.len());
            let value = std::mem::replace(value, stands_in.into());
            self.0.push(value.into_vec());
        }
    }

    /// `document` as JSON, with each byte string put aside back in its place.
    fn restored(self, document: toml::Table) -> Value {
        let mut document = serde_json::to_value(document).unwrap_or(Value::Null);
        let mut aside: Vec<Value> = self
            .0
            .into_iter()
            .map(|bytes| json!(Bytes(bytes)))
            .collect();
        put_back(&mut document, &mut aside);
        document
    }
}

/// Replaces each text in `value` that stands in for a byte string of `aside`
/// by it, once each.
fn put_back(value: &mut Value, aside: &mut [Value]) {
    match value {
        Value::String(text) => {
            if let Some(held) = text
                .strip_prefix(STANDS_IN)
                .and_then(|place| place.parse::<usize>().ok())
                .and_then(|place| aside.get_mut(place))
            {
                *value = held.take();
            }
        }
        Value::Array(values) => values.iter_mut().for_each(|value| put_back(value, aside)),
        Value::Object(members) => members
            .values_mut()
            .for_each(|value| put_back(value, aside)),
        _ => {}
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
