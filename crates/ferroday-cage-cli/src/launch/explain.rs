//! What `--explain` prints in place of a launch: what the launch would decide
//! about each thing asked, and which setting decides it.

use std::process::ExitCode;

use ferroday_cage::{DestinationQuery, Explanation, PathQuery, SyscallQuery};
use serde::Serialize;

use super::Launch;
use super::start::{Launcher, build};
use crate::args::parsed;
use crate::events::Fault;
use crate::exit::{Diagnostic, fail};
use crate::output;

/// One thing `--explain` asks about, as `KIND:VALUE` names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Query {
    /// `syscall:`, a system call and the arguments that are known.
    Syscall(SyscallQuery),
    /// `destination:`, a flow or a name.
    Destination(DestinationQuery),
    /// `path:`, a path the command could open.
    Path(PathQuery),
}

/// The kinds a query is one of, as `--explain` spells them.
const KINDS: &str = "path, syscall or destination";

/// Parses a `--explain` value, `KIND:VALUE`, the value by the library's own
/// reading of that kind of query.
pub(crate) fn parse_query(flag: &str, value: &str) -> Result<Query, String> {
    let (kind, asked) = value.split_once(':').ok_or_else(|| {
        format!("{flag} takes KIND:VALUE, the kind {KINDS}, and {value:?} names no kind")
    })?;
    match kind {
        "syscall" => parsed(flag, asked).map(Query::Syscall),
        "destination" => parsed(flag, asked).map(Query::Destination),
        "path" => parsed(flag, asked).map(Query::Path),
        other => Err(format!("{flag} explains a {KINDS}, and {other:?} is none")),
    }
}

/// What `--explain --json` prints: every explanation, in the order asked.
#[derive(Serialize)]
struct Explained<'a> {
    explanations: &'a [Explanation],
}

impl<B: Launcher> Launch<B> {
    /// Builds the launch and prints what it would decide about each of
    /// `queries`, without starting it: `--explain`.
    ///
    /// A destination is explained with the launch's network stack attached,
    /// where it has one. The stack reads the host's own networks first, where
    /// a rule decides by them, as an attachment made now would.
    ///
    /// With `json`, the explanations are one document, a list in the order
    /// asked.
    pub(super) fn explain(self, queries: &[Query], json: bool) -> ExitCode {
        let stack = match self.beside.stack.map(|stack| stack.with_own_networks()) {
            Some(Ok(stack)) => Some(stack),
            Some(Err(err)) => {
                return fail(Diagnostic(Fault::doing(
                    "fcage",
                    "cannot read the host's networks for the network stack's rules",
                    &err,
                )));
            }
            None => None,
        };
        let built = match build(self.builder) {
            Ok(built) => built,
            Err(failure) => return failure.report(),
        };
        let explanations: Vec<Explanation> = queries
            .iter()
            .map(|query| match query {
                Query::Syscall(call) => B::explain_syscall(&built, call),
                Query::Destination(to) => B::explain_destination(&built, stack.as_ref(), to),
                Query::Path(path) => B::explain_path(&built, path),
            })
            .collect();
        if json {
            let explanations = &explanations[..];
            return output::print_json("the explanations", &Explained { explanations });
        }
        output::print_stdout("the explanations", |out| {
            for (at, explanation) in explanations.iter().enumerate() {
                if at > 0 {
                    writeln!(out)?;
                }
                writeln!(out, "{explanation}")?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_is_a_kind_and_what_the_library_reads_of_it() {
        let query = |value| parse_query("--explain", value);
        assert_eq!(
            query("syscall:socket,16"),
            Ok(Query::Syscall("socket,16".parse().expect("a query")))
        );
        assert_eq!(
            query("destination:tcp:192.0.2.7:443"),
            Ok(Query::Destination(
                "tcp:192.0.2.7:443".parse().expect("a query")
            ))
        );
        // The value's own colons are its own.
        assert_eq!(
            query("destination:example.com"),
            Ok(Query::Destination("example.com".parse().expect("a query")))
        );
        let refused = |value| query(value).expect_err(value);
        assert!(refused("mount").contains("names no kind"));
        assert!(refused("file:/etc/passwd").contains("\"file\" is none"));
        assert_eq!(
            query("path:/etc/passwd"),
            Ok(Query::Path("/etc/passwd".parse().expect("a query")))
        );
        assert!(refused("path:etc/passwd").contains("is no path to explain"));
        // The library's own refusal, behind the flag's name.
        assert!(refused("syscall:nosuchcall").starts_with("--explain: \"nosuchcall\" names no"));
        assert!(refused("destination:192.0.2.7").contains("an address needs a port"));
    }
}
