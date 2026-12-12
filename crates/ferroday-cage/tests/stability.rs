//! The promises the stability chapter makes about the API's shape, checked
//! against the committed API snapshot.
//!
//! `docs/src/stability.md` says every public enum is `#[non_exhaustive]`, and
//! so is every struct variant, which is what lets a variant or a field arrive
//! in a patch release. Neither is something the compiler or a semver checker
//! insists on: a new enum or a new struct variant without the attribute
//! compiles, and is then a breaking change to mark later. The snapshot names
//! every public item with its attributes, and the CI `api` job holds it to the
//! code, so reading it here holds the code to the chapter.

use std::collections::{BTreeMap, BTreeSet};

/// The committed snapshot, which the CI `api` job regenerates and diffs.
const SNAPSHOT: &str = include_str!("../public-api.txt");

/// Whether an item line carries `#[non_exhaustive]` among its attributes.
fn non_exhaustive(attributes: &str) -> bool {
    attributes
        .split_whitespace()
        .any(|attribute| attribute == "#[non_exhaustive]")
}

/// Splits a snapshot line into its leading attributes and the item after them.
fn attributes_and_item(line: &str) -> (&str, &str) {
    match line.find("pub ") {
        Some(at) => (&line[..at], &line[at..]),
        None => ("", line),
    }
}

/// Every public enum the snapshot names without `#[non_exhaustive]`.
fn exhaustive_enums(snapshot: &str) -> Vec<String> {
    snapshot
        .lines()
        .filter_map(|line| {
            let (attributes, item) = attributes_and_item(line);
            let path = item.strip_prefix("pub enum ")?;
            (!non_exhaustive(attributes)).then(|| path.to_string())
        })
        .collect()
}

/// Every struct variant the snapshot names without `#[non_exhaustive]`.
///
/// A struct variant is one with named fields, which the snapshot lists as
/// `pub Enum::Variant::field: Type` after the variant's own line.
fn exhaustive_struct_variants(snapshot: &str) -> Vec<String> {
    let enums: BTreeSet<&str> = snapshot
        .lines()
        .filter_map(|line| attributes_and_item(line).1.strip_prefix("pub enum "))
        .map(|path| path.split('<').next().unwrap_or(path))
        .collect();
    let mut variants: Vec<(String, bool)> = Vec::new();
    let mut with_fields = BTreeSet::new();
    for line in snapshot.lines() {
        let (attributes, item) = attributes_and_item(line);
        let Some(path) = item.strip_prefix("pub ") else {
            continue;
        };
        if let Some((variant, _field)) = path
            .split_once(": ")
            .and_then(|(name, _)| name.rsplit_once("::"))
        {
            if variants.iter().any(|(known, _)| known == variant) {
                with_fields.insert(variant.to_string());
            }
            continue;
        }
        let Some((owner, _)) = path.rsplit_once("::") else {
            continue;
        };
        if enums.contains(owner) && !path.contains('(') {
            variants.push((path.to_string(), non_exhaustive(attributes)));
        }
    }
    variants
        .into_iter()
        .filter(|(variant, marked)| with_fields.contains(variant) && !marked)
        .map(|(variant, _)| variant)
        .collect()
}

#[test]
fn every_public_enum_is_non_exhaustive() {
    let exhaustive = exhaustive_enums(SNAPSHOT);
    assert!(
        exhaustive.is_empty(),
        "public enums without #[non_exhaustive]: {exhaustive:#?}",
    );
}

#[test]
fn every_struct_variant_is_non_exhaustive() {
    let exhaustive = exhaustive_struct_variants(SNAPSHOT);
    assert!(
        exhaustive.is_empty(),
        "struct variants without #[non_exhaustive]: {exhaustive:#?}",
    );
}

/// The two readings above find what they are for: a snapshot fragment written
/// the way `cargo public-api` renders one, with one of each shape left
/// unmarked.
#[test]
fn the_readings_find_an_unmarked_enum_and_struct_variant() {
    let fragment = "\
#[non_exhaustive] pub enum ferroday_cage::Marked
pub ferroday_cage::Marked::Unit
pub ferroday_cage::Marked::Tuple(u32)
#[non_exhaustive] pub ferroday_cage::Marked::Named
pub ferroday_cage::Marked::Named::field: u32
pub ferroday_cage::Marked::Bare
pub ferroday_cage::Marked::Bare::field: u32
pub enum ferroday_cage::Plain<'a>
pub ferroday_cage::Plain::Unit
impl ferroday_cage::Marked
pub fn ferroday_cage::Marked::new() -> Self
";
    assert_eq!(exhaustive_enums(fragment), ["ferroday_cage::Plain<'a>"]);
    assert_eq!(
        exhaustive_struct_variants(fragment),
        ["ferroday_cage::Marked::Bare"]
    );
}

/// The wrappers a forwarding implementation of one of the crate's traits is
/// written for, as the snapshot spells their paths.
const WRAPPERS: [&str; 2] = ["alloc::boxed::Box<", "alloc::sync::Arc<"];

/// The names of the methods the snapshot lists under the item line `header`,
/// whose methods it spells as `pub fn {owner}::{name}(...)`.
fn methods_under<'a>(snapshot: &'a str, header: &str, owner: &str) -> BTreeSet<&'a str> {
    let prefix = format!("pub fn {owner}::");
    snapshot
        .lines()
        .skip_while(|line| *line != header)
        .skip(1)
        .map_while(|line| line.strip_prefix(prefix.as_str()))
        .filter_map(|rest| rest.split('(').next())
        .collect()
}

/// Every implementation of one of the crate's traits for a [`WRAPPERS`] type
/// whose method list differs from the trait's, as `(implementation, the methods
/// it leaves out)`, and how many forwarding implementations were read.
fn unforwarded(snapshot: &str) -> (Vec<(String, Vec<String>)>, usize) {
    let mut gaps = Vec::new();
    let mut read = 0;
    for line in snapshot.lines() {
        let Some(rest) = line.strip_prefix("impl") else {
            continue;
        };
        let Some((head, wrapper)) = rest.rsplit_once(" for ") else {
            continue;
        };
        if !WRAPPERS.iter().any(|known| wrapper.starts_with(known)) {
            continue;
        }
        // The trait is the last path in the head, after any generics.
        let Some(trait_path) = head
            .rsplit(' ')
            .next()
            .filter(|path| path.starts_with("ferroday_cage::"))
        else {
            continue;
        };
        let Some(trait_header) = snapshot.lines().find(|candidate| {
            candidate
                .strip_prefix("pub trait ")
                .and_then(|named| named.strip_prefix(trait_path))
                .is_some_and(|after| after.is_empty() || after.starts_with([':', '<']))
        }) else {
            continue;
        };
        read += 1;
        let declared = methods_under(snapshot, trait_header, trait_path);
        let forwarded = methods_under(snapshot, line, wrapper);
        let missing: Vec<String> = declared
            .difference(&forwarded)
            .map(|name| name.to_string())
            .collect();
        if !missing.is_empty() {
            gaps.push((line.to_string(), missing));
        }
    }
    (gaps, read)
}

/// A boxed or shared delegate forwards every method of its trait, the
/// defaulted ones included.
///
/// A method a forwarding implementation leaves out still compiles, because the
/// trait supplies a default body, and the wrapper then runs that body instead
/// of the wrapped value's own override: a boxed transport would fetch a batch
/// one request at a time. Nothing but a comparison of the two method lists
/// notices, and the snapshot holds both.
#[test]
fn every_forwarding_implementation_forwards_every_method() {
    let (gaps, read) = unforwarded(SNAPSHOT);
    assert!(
        gaps.is_empty(),
        "methods a wrapper does not forward: {gaps:#?}"
    );
    // `Fetch` for `Box`, and `IdMapper` for `Box` and `Arc`: a rendering this
    // reading no longer recognizes would otherwise pass by reading nothing.
    assert!(
        read >= 3,
        "only {read} forwarding implementations were read"
    );
}

/// The reading above finds what it is for: a snapshot fragment written the way
/// `cargo public-api` renders one, with a wrapper that leaves out a defaulted
/// method.
#[test]
fn the_reading_finds_a_method_a_wrapper_does_not_forward() {
    let fragment = "\
pub trait ferroday_cage::Seam: core::marker::Send
pub fn ferroday_cage::Seam::defaulted(&mut self)
pub fn ferroday_cage::Seam::required(&mut self)
impl<S: ferroday_cage::Seam + ?core::marker::Sized> ferroday_cage::Seam for alloc::boxed::Box<S>
pub fn alloc::boxed::Box<S>::required(&mut self)
impl<S: ferroday_cage::Seam + ?core::marker::Sized> ferroday_cage::Seam for alloc::sync::Arc<S>
pub fn alloc::sync::Arc<S>::defaulted(&mut self)
pub fn alloc::sync::Arc<S>::required(&mut self)
";
    let (gaps, read) = unforwarded(fragment);
    assert_eq!(read, 2);
    assert_eq!(
        gaps,
        [(
            "impl<S: ferroday_cage::Seam + ?core::marker::Sized> ferroday_cage::Seam for \
             alloc::boxed::Box<S>"
                .to_string(),
            vec!["defaulted".to_string()],
        )],
    );
}

/// `tests/auto_traits.rs`, which pins `Send` and `Sync` for every public type.
const AUTO_TRAITS: &str = include_str!("auto_traits.rs");

/// The path a snapshot line's subject is at, its generics and any `where`
/// clause dropped.
fn bare_path(path: &str) -> &str {
    path.split(['<', ' ']).next().unwrap_or(path)
}

/// Every type the snapshot defines, by the path it is defined at: the subject
/// of each `Send` line. The snapshot writes one for every struct, enum and
/// union, whether or not it is `Send`, and none for a re-export, which it lists
/// bare at the path it is re-exported to.
fn defined_types(snapshot: &str) -> BTreeSet<&str> {
    snapshot
        .lines()
        .filter(|line| line.starts_with("impl"))
        .filter_map(|line| line.split_once("core::marker::Send for "))
        .map(|(_, path)| bare_path(path))
        .collect()
}

/// Every type `auto_traits.rs` asserts an auto trait of, by its full path, and
/// every name its list of types that deliberately have neither records: those
/// each entry of the list opens with ([`recorded_types`]).
///
/// The file names a type through the `use` declarations of the module the
/// assertion sits in: `use ferroday_cage::provision::debian;` makes
/// `debian::Plan` name `ferroday_cage::provision::debian::Plan`,
/// `use ferroday_cage as netstack;` makes `netstack::NetStack` a type at the
/// crate's root, and a braced list names each of its leaves. A module is a
/// `mod` line and the `}` that closes it, each at the start of a line.
fn pinned_types(source: &str) -> (BTreeSet<String>, BTreeSet<&str>) {
    let root: BTreeMap<String, String> =
        [("ferroday_cage".to_string(), "ferroday_cage".to_string())].into();
    let mut names = root.clone();
    let mut asserted = BTreeSet::new();
    let mut declaration = String::new();
    for line in source.lines() {
        if line.starts_with("mod ") || line == "}" {
            names = root.clone();
            continue;
        }
        let text = line.trim();
        if text.starts_with("use ") || !declaration.is_empty() {
            declaration.push_str(text);
            declaration.push(' ');
            if text.ends_with(';') {
                bind(&declaration, &mut names);
                declaration.clear();
            }
            continue;
        }
        let Some((_, argument)) = text.split_once("::<") else {
            continue;
        };
        let argument = argument
            .rsplit_once(">()")
            .map_or(argument, |(inner, _)| inner);
        for path in argument.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':')) {
            let (head, rest) = path.split_once("::").unwrap_or((path, ""));
            if let Some(full) = names.get(head) {
                let full = if rest.is_empty() {
                    full.clone()
                } else {
                    format!("{full}::{rest}")
                };
                asserted.insert(full);
            }
        }
    }
    let recorded = source
        .split_once("Deliberately neither")
        .map_or("", |(_, section)| section)
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("// - "))
        .flat_map(recorded_types)
        .map(bare_path)
        .collect();
    (asserted, recorded)
}

/// The types one entry of the list records: the names it opens with, each
/// between backticks, with `and` or a comma between them.
///
/// Only those. The prose of an entry names other types too, one it contrasts
/// with or a trait a type borrows, and a type named there that the file asserts
/// would otherwise read as recorded, so its assertion could go unnoticed.
fn recorded_types(entry: &str) -> Vec<&str> {
    let mut types = Vec::new();
    let mut rest = entry;
    while let Some((name, after)) = rest
        .strip_prefix('`')
        .and_then(|named| named.split_once('`'))
    {
        types.push(name);
        let Some(next) = [", and ", " and ", ", "]
            .iter()
            .find_map(|joint| after.strip_prefix(joint))
        else {
            break;
        };
        rest = next;
    }
    types
}

/// Adds the names one `use` declaration of the crate binds to `names`.
fn bind(declaration: &str, names: &mut BTreeMap<String, String>) {
    let declaration = declaration
        .trim()
        .trim_start_matches("use ")
        .trim_end_matches(';');
    let (tree, alias) = match declaration.split_once(" as ") {
        Some((tree, alias)) => (tree, Some(alias.trim())),
        None => (declaration, None),
    };
    let tree: String = tree.split_whitespace().collect();
    if !tree.starts_with("ferroday_cage") {
        return;
    }
    if let Some(alias) = alias {
        names.insert(alias.to_string(), tree);
    } else if let Some((prefix, list)) = tree.split_once("::{") {
        for leaf in list
            .trim_end_matches('}')
            .split(',')
            .filter(|leaf| !leaf.is_empty())
        {
            names.insert(leaf.to_string(), format!("{prefix}::{leaf}"));
        }
    } else {
        let leaf = tree.rsplit("::").next().unwrap_or(&tree).to_string();
        names.insert(leaf, tree);
    }
}

/// The public types `auto_traits.rs` neither asserts nor records, given its
/// source and the snapshot.
fn unpinned<'a>(source: &str, snapshot: &'a str) -> Vec<&'a str> {
    let (asserted, recorded) = pinned_types(source);
    defined_types(snapshot)
        .into_iter()
        .filter(|path| !asserted.contains(*path))
        .filter(|path| {
            !recorded
                .iter()
                .any(|name| path.ends_with(&format!("::{name}")))
        })
        .collect()
}

/// CONTRIBUTING says `auto_traits.rs` pins `Send` and `Sync` for every public
/// type, which nothing makes a new type's author do. Losing an auto trait is a
/// breaking change the compiler reports only where an assertion asks.
#[test]
fn every_public_type_has_its_auto_traits_pinned() {
    let missing = unpinned(AUTO_TRAITS, SNAPSHOT);
    assert!(
        missing.is_empty(),
        "public types tests/auto_traits.rs neither asserts nor records: {missing:#?}",
    );
}

/// The reading above follows each form `auto_traits.rs` names a type in, and
/// finds a type no form names.
#[test]
fn the_reading_resolves_each_form_a_type_is_named_in() {
    let source = "\
const _: () = assert_send_sync::<ferroday_cage::Root>();

mod listed {
    use ferroday_cage::module::{
        First, Second,
    };

    use super::*;

    const _: () = assert_send_sync::<First>();
    const _: () = assert_send::<Holder<Second>>();
}

mod aliased {
    use ferroday_cage as aliased;
    use ferroday_cage::module;

    const _: () = assert_send_sync::<aliased::AtRoot>();
    const _: () = assert_send_sync::<module::Third<'_>>();
}

// Deliberately neither `Send` nor `Sync`.
//
// - `Borrowing<'a>` and `Lending<'a>`, and `module::Held` borrow what carries
//   no thread bounds. `Contrasted` is the piece that crosses threads, and is
//   asserted above.
//
// A consumer moves the inputs instead; `Closing`, asserted above, is why.
";
    let snapshot = "\
impl core::marker::Send for ferroday_cage::Root
impl core::marker::Send for ferroday_cage::module::First
impl core::marker::Send for ferroday_cage::module::Second
impl<'a> core::marker::Send for ferroday_cage::module::Third<'a>
impl core::marker::Send for ferroday_cage::AtRoot
impl<'a> !core::marker::Send for ferroday_cage::module::Borrowing<'a>
impl<'a> !core::marker::Send for ferroday_cage::module::Lending<'a>
impl !core::marker::Send for ferroday_cage::module::Held
impl core::marker::Send for ferroday_cage::Contrasted
impl core::marker::Send for ferroday_cage::Closing
impl<T> core::marker::Send for ferroday_cage::Missing<T> where T: core::marker::Send
pub struct ferroday_cage::Reexported
";
    // A type the list's prose names beside the ones it records is not
    // recorded by that: its assertion is what pins it, and neither is here.
    assert_eq!(
        unpinned(source, snapshot),
        [
            "ferroday_cage::Closing",
            "ferroday_cage::Contrasted",
            "ferroday_cage::Missing",
        ]
    );
}
