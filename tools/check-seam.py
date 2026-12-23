#!/usr/bin/env python3
"""Check the boundary between the userland side of `provision` and the rest.

The userland side is the three archive layers (`provision::debian`, `alpine`,
`gentoo`) and the archive machinery only they use: the transport, digests, the
plan-document syntax, OpenPGP, the package cache, mirror coordination, layered
builds and their observers. Its shape is driven by three external archives'
formats, the part of the library most likely to have to move, tied to the
version number of the part least likely to. `docs/src/stability.md` records how
it versions with the library. What this check keeps true is that the userland
side could become a crate of its own cheaply.

A crate of its own could reach the rest of this crate through its public API
and nothing else. Every item it reaches that is not public API is a cost that
would be paid first, and `tools/seam.toml` records each of them with what it
would cost. There are three costs: the item is one of the operations both sides
share, a small unit each side would copy, or a test's helper. A reach that is
none of them has no entry to be recorded under, so it goes through the public
API or does not land. `tools/shared-api.py` renders the shared operations as one
interface and holds its shape.

Three more things are recorded or refused, because each is the same cost spelled
another way:

- **Reverse edges.** Code outside the userland side that names an item inside
  it. A crate of its own could not be named back.
- **Userland feature gates outside it.** Each `feature = "debian"`, `"alpine"`
  or `"gentoo"` in the rest of the crate is code that knows the userlands
  exist.
- **Refused outright:** a layer naming another layer, by a path or by a glob
  import of it, since the three formats are deliberately not shared; a
  glob import across the seam, in either direction, whose names the code then
  uses bare, where no count can see them; and the shared machinery knowing the
  layers at all. The machinery is the userland side less the layers and the
  modules that list them. It names no layer, by a path, by one of its types or
  in prose, and gates nothing on a userland feature, in code or in tests, so a
  provisioner of another kind could be written against it as it stands. A
  format or its tools it may name: `apt` reads a coordinate so, whoever asks.

This compares the record against the tree and fails on any difference, so a new
reach is *chosen*, in a diff a reviewer can see, and a reach that goes away is
recorded as gone in the change that removed it.

How a reach is read. Every path the userland side spells is resolved to the item
it names: a `use` tree, grouped or aliased; a `crate::`, `super::`, `self::` or
`$crate::` path; and a path that starts from a name a `use` bound or from a child
module. Resolution follows `use` bindings, so a reach through a re-export counts
as a reach of the item re-exported; it follows a glob import to the names the
imported module binds with a `use`; and it knows a test module's `super::` from
its file's. A reach is public when `crates/ferroday-cage/public-api.txt` lists
the item at its own path or at the path a `pub use` re-exports it to. Public
reaches are counted but not recorded. Each run first holds the resolver to the
cases in `CASES`, and refuses to count anything when one of them comes out
wrong.

What it cannot see. A method called on a value, and a field, are not paths, and
reading text cannot tell whose they are. A reach of that kind is a cost all the
same; the type it belongs to is recorded here, and the compiler is what lists
its members. Nor does a glob import reach the items its module defines, only the
names that module binds: a reach through one is a bare name, which reading text
cannot place, and that is why a glob import across the seam is refused.

Counts are of spellings, as a reviewer reads them: each path is one reach,
whether it names a type, a function or an associated function. A count is kept
for the code and another for its tests, which `tools/rust_source.py` separates.

Usage:

    python3 tools/check-seam.py [--rekey OLD=NEW]...

Exits non-zero, naming every difference, when the tree and the record disagree.

A move changes the keys an entry is recorded under while what it counts stays
the same: a gate's file, or a reached item's module path. `--rekey OLD=NEW`
re-keys the record to follow it, a file for the gates and a module path for the
reach and reverse entries, and writes the record only when the check then
passes. `tools/rekey.py` says what it checks.
"""

from __future__ import annotations

import re
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

# The reading `tools/check-idioms.py` takes, and for the same reason: a doc
# link naming another layer is prose about it rather than a use of it. Unlike
# that check, this one reads test code too, in a count of its own. The reader is
# found beside this script, which names its own directory since `python3 -I`
# does not, and a run leaves no bytecode beside it.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rekey import Entry, Rekeying, moves, rekeyed  # noqa: E402
import rust_modules  # noqa: E402
from rust_modules import USE, Module, inline_spans, read, use_tree  # noqa: E402
from rust_source import code, code_of, strip_comments  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
RECORD = REPO / "tools" / "seam.toml"
SRC = REPO / "crates" / "ferroday-cage" / "src"
API = REPO / "crates" / "ferroday-cage" / "public-api.txt"

# What a reach would cost, and so the only values `cost` takes in the record.
# `tools/seam.toml` says what each means.
COSTS = ("share", "copy", "test")

# A path in an expression or a type that starts from the crate root or climbs
# out of the current module. `$crate` in a macro body is the crate root too.
ROOTED = re.compile(r"\b(?:crate|super|self)(?:::[A-Za-z_][A-Za-z0-9_]*)+")

# A path of two or more segments that does not start one of the rooted forms
# above, nor continue another path. Its first segment is resolved against the
# names in scope where it is written.
RELATIVE = re.compile(
    r"(?<![\w:$])([A-Za-z_][A-Za-z0-9_]*)((?:::[A-Za-z_][A-Za-z0-9_]*)+)"
)

# A conditional-compilation predicate, as an attribute or the macro.
CFG = re.compile(r"\bcfg(_attr)?\s*!?\s*\(")

# A userland feature, named in a predicate.
GATE = re.compile(r'\bfeature\s*=\s*"(?:debian|alpine|gentoo)"')


def module_of(path: Path) -> Module:
    """The module a source file defines, as its path from the crate root."""
    return rust_modules.module_of(path, SRC)


@dataclass
class Source(rust_modules.Source):
    """One file, read whole and without its tests."""

    def texts(self) -> dict[str, str]:
        """The two readings a count is taken over; the tests' count is their
        difference."""
        return {"code": self.built, "all": self.whole}


@dataclass
class Tree(rust_modules.Tree):
    """The crate's modules, the names each binds, and its public paths."""

    public: set[str] = field(default_factory=set)
    # (module, item) -> the paths a `pub use` re-exports it at
    reexports: dict[tuple[Module, str], list[Module]] = field(default_factory=dict)

    def is_public(self, module: Module, item: str, member: str | None) -> bool:
        """Whether the API snapshot lists `item` (or its `member`) at its own
        path or at one a `pub use` re-exports it to."""
        seen, paths = set(), [module + (item,)]
        while paths:
            path = paths.pop()
            if path in seen:
                continue
            seen.add(path)
            spelled = "::".join(path + ((member,) if member else ()))
            if spelled in self.public:
                return True
            paths += self.reexports.get((path[:-1], path[-1]), [])
        return False


def api_paths() -> set[str]:
    """Every path the API snapshot declares an item at, generics removed."""
    text = API.read_text(encoding="utf-8").replace("->", " ")
    while True:
        bare = re.sub(r"<[^<>]*>", "", text)
        if bare == text:
            break
        text = bare
    return set(re.findall(r"\bferroday_cage::([A-Za-z_][\w]*(?:::[A-Za-z_]\w*)*)", text))


def read_tree(sources: list[Source], public: set[str] | None = None) -> Tree:
    """Every module, every name a `use` binds, and every public path: the API
    snapshot's, unless `public` names them."""
    tree = Tree(public=api_paths() if public is None else public)
    rust_modules.bind(tree, sources)
    for module, names in tree.bindings.items():
        for name, (target, exported) in names.items():
            if exported:
                defined, item, member = tree.resolve(target)
                if item and not member:
                    tree.reexports.setdefault((defined, item), []).append(module + (name,))
    return tree


@dataclass
class Reach:
    """A path one file spells, resolved."""

    module: Module
    item: str
    member: str | None
    # Spelled by a `use` that re-exports it, which is how a module's public
    # paths are laid out rather than a use of what it names.
    reexport: bool

    def key(self) -> str:
        named = list(self.module) + [self.item]
        if self.member and self.member[:1].islower():
            named.append(self.member)
        return "::".join(named)


def reaches_in(tree: Tree, source: Source, text: str) -> tuple[list[Reach], list[str]]:
    """Every path `text` spells that names an item, resolved; and every glob
    import, by the module it imports from."""
    # Paths are read with every literal blanked, so a doc string's link is not
    # one: `#[cfg_attr(feature = "debian", doc = "[`Debian`](debian::Debian)")]`.
    text = read(text)[1]
    spans = inline_spans(text)
    found, globs, consumed = [], [], []
    for declaration in USE.finditer(text):
        consumed.append((declaration.start(), declaration.end()))
        module = tree.scope(source, declaration.start(), spans)
        exported = declaration.group(1) is not None
        for segments, name in use_tree(declaration.group(2)):
            target = tree.absolute(segments, module)
            if target is None:
                continue
            if name == "*":
                globs.append("::".join(tree.resolve(target)[0]) or "crate")
                continue
            defined, item, member = tree.resolve(target)
            if item:
                found.append(Reach(defined, item, member, exported))

    def inside_use(at: int) -> bool:
        return any(start <= at < end for start, end in consumed)

    for match in ROOTED.finditer(text):
        if inside_use(match.start()):
            continue
        module = tree.scope(source, match.start(), spans)
        target = tree.absolute(match.group(0).split("::"), module)
        if target:
            defined, item, member = tree.resolve(target)
            if item:
                found.append(Reach(defined, item, member, False))
    for match in RELATIVE.finditer(text):
        if inside_use(match.start()) or match.group(1) in ("crate", "super", "self"):
            continue
        module = tree.scope(source, match.start(), spans)
        segments = [match.group(1)] + match.group(2).split("::")[1:]
        target = tree.absolute(segments, module)
        if target:
            defined, item, member = tree.resolve(target)
            if item:
                found.append(Reach(defined, item, member, False))
    return found, globs


# A line break inside a run of comment lines, which a phrase may span.
WRAPPED = re.compile(r"\n[ \t]*//[/!]?[ \t]*")


def layers_named(text: str, layers: list[str]) -> list[str]:
    """Every place `text`, comments included, names one of `layers`: a path
    through its module or its type, a type of its own, or the layer in prose.
    A distribution named for its format, `Debian's archives`, is none."""
    module = "|".join(layers)
    title = "|".join(layer.capitalize() for layer in layers)
    phrase = re.compile(
        rf"\b(?:{module}|{title})::\w+"
        rf"|\b(?:{title})(?:Error|Event|Observer|Builder)\b"
        rf"|\b(?:{title})(?:'s)?(?:(?:,| and| or) (?:{title})(?:'s)?)*"
        rf" (?:layer|builder|provisioner)s?\b"
    )
    return [match.group(0) for match in phrase.finditer(WRAPPED.sub(" ", text))]


def gates_in(text: str) -> int:
    """How many `cfg` predicates in `text` name a userland feature: one for
    `cfg(any(feature = "debian", feature = "alpine"))`, as for each other.

    A `cfg_attr`'s predicate is its first argument; what it applies is not
    read, since a doc string there can spell anything."""
    kept, shape = read(text)
    found = 0
    for match in CFG.finditer(shape):
        opening = match.end() - 1
        depth, at, comma, closing = 0, opening, None, None
        while at < len(shape):
            if shape[at] == "(":
                depth += 1
            elif shape[at] == ")":
                depth -= 1
                if depth == 0:
                    closing = at
                    break
            elif shape[at] == "," and depth == 1 and comma is None:
                comma = at
            at += 1
        end = comma if match.group(1) and comma is not None else closing
        if end is not None and GATE.search(kept[opening:end]):
            found += 1
    return found


@dataclass
class Census:
    """What the tree holds, in the record's terms."""

    reaches: dict[str, Counter] = field(default_factory=dict)
    reverse: dict[str, Counter] = field(default_factory=dict)
    gates: dict[str, Counter] = field(default_factory=dict)
    public: int = 0
    refused: list[str] = field(default_factory=list)


def counted(by_text: dict[str, Counter]) -> Counter:
    """Each key's count in the code, and in the tests: the whole file's count
    less the code's."""
    out: Counter = Counter()
    for key, number in by_text["code"].items():
        out[(key, "code")] = number
    for key, number in (by_text["all"] - by_text["code"]).items():
        out[(key, "tests")] = number
    return out


def take_census(userland: list[str], layers: list[str], rosters: list[str]) -> Census:
    """Reads every source file of the crate and counts what the record
    holds: `userland` names the modules of `provision` on the userland side,
    `layers` the ones among them that may not name each other, and `rosters`
    the ones that list the layers. The rest are the shared machinery, which
    names no layer."""
    paths = sorted(SRC.rglob("*.rs"))
    sources = []
    for path in paths:
        whole = strip_comments(path.read_text(encoding="utf-8"))[0]
        sources.append(Source(path, module_of(path), whole, code(path)))
    tree = read_tree(sources)

    def side(module: Module) -> str | None:
        """The userland module `module` belongs to, if it belongs to one."""
        if len(module) >= 2 and module[0] == "provision" and module[1] in userland:
            return module[1]
        return None

    census = Census()
    reaches: Counter = Counter()
    reverse: Counter = Counter()
    for source in sources:
        mine = side(source.module)
        relative = str(source.path.relative_to(REPO))
        by_text: dict[str, Counter] = {}
        reverse_text: dict[str, Counter] = {}
        for kind, text in source.texts().items():
            found, globs = reaches_in(tree, source, text)
            by_text[kind], reverse_text[kind] = Counter(), Counter()
            for reach in found:
                theirs = side(reach.module)
                if mine is not None and theirs is None:
                    member = reach.member if reach.member and reach.member[:1].islower() else None
                    if tree.is_public(reach.module, reach.item, member):
                        if kind == "code":
                            census.public += 1
                    else:
                        by_text[kind][reach.key()] += 1
                elif (
                    kind == "code"
                    and mine in layers
                    and theirs in layers
                    and theirs != mine
                ):
                    census.refused.append(f"{relative} names {theirs}: {reach.key()}")
                elif mine is None and theirs is not None and not reach.reexport:
                    reverse_text[kind][reach.key()] += 1
            for glob in globs:
                module = tuple(glob.split("::")) if glob != "crate" else ()
                theirs = side(module)
                across = (mine is None) != (theirs is None)
                # A layer's glob of another layer is refused where a named
                # reach would be: in code.
                between = (
                    kind == "code" and mine in layers and theirs in layers and theirs != mine
                )
                if across or between:
                    census.refused.append(f"{relative} imports {glob}::*")
            if mine is None:
                census.gates.setdefault(relative, Counter())[kind] = gates_in(text)
        if mine is not None and mine not in layers and mine not in rosters:
            gates = gates_in(source.whole)
            if gates:
                census.refused.append(f"{relative} gates on a userland feature, {gates} times")
            raw = source.path.read_text(encoding="utf-8")
            for name in layers_named(raw, layers):
                census.refused.append(f"{relative} names a layer: {name}")
        reaches += counted(by_text)
        reverse += counted(reverse_text)
    census.refused = sorted(set(census.refused))
    for (key, kind), number in reaches.items():
        census.reaches.setdefault(key, Counter())[kind] = number
    for (key, kind), number in reverse.items():
        census.reverse.setdefault(key, Counter())[kind] = number
    gates = {}
    for path, by_kind in census.gates.items():
        code_gates = by_kind["code"]
        test_gates = by_kind["all"] - by_kind["code"]
        if code_gates or test_gates:
            gates[path] = Counter({"code": code_gates, "tests": test_gates})
    census.gates = gates
    return census


def differences(
    label: str, recorded: dict[str, Counter], found: dict[str, Counter]
) -> list[str]:
    """How the tree differs from the record, one line each."""
    lines = []

    def spelled(counts: Counter) -> str:
        return f"code {counts['code']}, tests {counts['tests']}"

    for key in sorted(set(recorded) | set(found)):
        was, now = recorded.get(key, Counter()), found.get(key, Counter())
        if (was["code"], was["tests"]) == (now["code"], now["tests"]):
            continue
        if not (was["code"] or was["tests"]):
            lines.append(f"    new      {label} {key}: {spelled(now)}")
        elif not (now["code"] or now["tests"]):
            lines.append(f"    gone     {label} {key}: was {spelled(was)}")
        else:
            lines.append(f"    changed  {label} {key}: {spelled(was)} -> {spelled(now)}")
    return lines


def recorded(entries: list[dict], key: str) -> dict[str, Counter]:
    """The record's entries, keyed by `key`, as counts for code and tests."""
    return {
        entry[key]: Counter({"code": entry.get("code", 0), "tests": entry.get("tests", 0)})
        for entry in entries
    }


# Each case: a crate's files by module, the module whose reaches are read, and
# the keys it must resolve to, in its code and in the whole file, with the
# modules it imports whole. A re-export's key is marked. The census is only as
# good as this reading, and a reading that goes wrong reports "unchanged".
CASES = [
    (
        "a use tree, grouped and aliased, and the paths through its names",
        {
            "a": "pub struct B;\npub fn free() {}\npub mod child { pub fn deep() {} }\n",
            "u": """
                use crate::{a::{self, B as C}};
                use super::a::child;
                fn f() { let _ = C::new(); a::free(); child::deep(); }
            """,
        },
        "u",
        ["a::B", "a::B::new", "a::child::deep", "a::free"],
        ["a::B", "a::B::new", "a::child::deep", "a::free"],
        [],
    ),
    (
        "rooted paths: the crate, super, self, and $crate in a macro",
        {
            "a": "pub fn free() {}\n",
            "p": "pub fn here() {}\npub mod q;\n",
            "p::q": """
                macro_rules! m { () => { $crate::a::free() } }
                fn f() { crate::a::free(); super::here(); self::g(); }
                fn g() {}
            """,
        },
        "p::q",
        ["a::free", "a::free", "p::here", "p::q::g"],
        ["a::free", "a::free", "p::here", "p::q::g"],
        [],
    ),
    (
        "a path through a re-export reaches the item re-exported",
        {
            "a": "pub struct B;\n",
            "r": "pub use crate::a::B;\n",
            "u": "use crate::r;\nfn f() { let _ = r::B::new(); }\n",
        },
        "u",
        ["a::B::new"],
        ["a::B::new"],
        [],
    ),
    (
        "the re-export itself is marked",
        {"a": "pub struct B;\n", "r": "pub use crate::a::B;\n"},
        "r",
        ["a::B (re-export)"],
        ["a::B (re-export)"],
        [],
    ),
    (
        "a glob import, followed to the names its module binds",
        {
            "a": "pub struct B;\n",
            "r": "pub use crate::a::B;\n",
            "g": "use crate::r::*;\nfn f() { let _ = B::new(); }\n",
        },
        "g",
        ["a::B::new"],
        ["a::B::new"],
        ["r"],
    ),
    (
        # Which is why a glob import across the seam is refused rather than read.
        "a glob import does not reach the items its module defines",
        {
            "a": "pub struct B;\n",
            "g": "use crate::a::*;\nfn f() { let _ = B::new(); }\n",
        },
        "g",
        [],
        [],
        ["a"],
    ),
    (
        "a test module's own imports and super, counted apart",
        {
            "a": "pub struct B;\n",
            "u": """
                use crate::a::B;
                fn f() {}
                #[cfg(test)]
                mod tests {
                    use super::B;
                    fn t() { super::f(); let _ = B::new(); }
                }
            """,
        },
        "u",
        ["a::B"],
        ["a::B", "a::B", "a::B::new", "u::f"],
        [],
    ),
    (
        "a literal, a doc string and a method call are not paths",
        {
            "a": "pub struct B;\n",
            "u": """
                use crate::a::B;
                #[doc = "[B](a::B)"]
                fn f(x: B) { let _ = "crate::a::B"; x.method(); }
            """,
        },
        "u",
        ["a::B"],
        ["a::B"],
        [],
    ),
]


# Each case: a text, and what in it names a layer.
NAMING = [
    (
        "/// [`Debian::available`](super::debian::Debian::available)",
        ["Debian::available", "debian::Debian"],
    ),
    ("// as `DebianError` does\n", ["DebianError"]),
    (
        "    /// 503. The Alpine and\n    /// Gentoo layers' tests use it.\n",
        ["Alpine and Gentoo layers"],
    ),
    ("//! which is the Debian\n//! layer's.\n", ["Debian layer"]),
    ("//! Debian's archives and an apk index, `http://deb.debian.org/debian`\n", []),
    ("//! as a Debian pool or a Gentoo binary package, whose layer reads it\n", []),
]


def self_test() -> list[str]:
    """Every case the resolver reads wrong, described; the public reading,
    which follows a re-export to the path the snapshot lists; and the reading
    of what names a layer."""
    import textwrap

    failures = []
    for text, expected in NAMING:
        got = layers_named(text, ["alpine", "debian", "gentoo"])
        if got != expected:
            failures.append(f"{text!r}: names {got}, expected {expected}")
    for name, files, reader, code_keys, all_keys, globs in CASES:
        sources = []
        for module, text in {"": "", **files}.items():
            text = textwrap.dedent(text).strip("\n") + "\n"
            path = Path(f"<{name}: {module or 'crate'}>")
            parts = tuple(module.split("::")) if module else ()
            sources.append(Source(path, parts, strip_comments(text)[0], code_of(text, path)))
        tree = read_tree(sources, public={"r::B"})
        source = next(s for s in sources if "::".join(s.module) == reader)
        for kind, expected in (("code", code_keys), ("all", all_keys)):
            found, imported = reaches_in(tree, source, source.texts()[kind])
            got = sorted(r.key() + (" (re-export)" if r.reexport else "") for r in found)
            if got != expected:
                failures.append(f"{name}: {kind} reaches {got}, expected {expected}")
            if imported != globs:
                failures.append(f"{name}: {kind} imports {imported} whole, expected {globs}")
        if name.startswith("the re-export") and not (
            tree.is_public(("a",), "B", None) and not tree.is_public(("a",), "free", None)
        ):
            failures.append(f"{name}: an item listed at its re-export reads as not public")
    return failures


def main() -> int:
    problems = self_test()
    if problems:
        print("The resolver reads cases it must read wrong:", file=sys.stderr)
        for problem in problems:
            print(f"    {problem}", file=sys.stderr)
        return 1
    pairs, rest = moves(sys.argv[1:])
    if rest:
        print(__doc__, file=sys.stderr)
        return 2
    text = RECORD.read_text(encoding="utf-8")
    record = tomllib.loads(text)
    userland, layers = record["userland"], record["layers"]
    census = take_census(userland, layers, record["rosters"])

    def rekey_entries(rekeying: Rekeying, found: list[Entry]) -> None:
        gates = {path: (n["code"], n["tests"]) for path, n in census.gates.items()}
        rekeying.files([e for e in found if e.table == "gate"], ("code", "tests"), gates, "gate")
        for table in ("reach", "reverse", "method", "kept", "foreign"):
            rekeying.items([e for e in found if e.table == table], table)

    rekeying = rekeyed(text, pairs, rekey_entries) if pairs else None
    if rekeying:
        text = rekeying.result()
        record = tomllib.loads(text)
    failures = []

    operations = [entry["name"] for entry in record.get("operation", [])]
    reaches, methods = record.get("reach", []), record.get("method", [])
    shared = [entry for entry in reaches if entry.get("cost") == "share"] + methods
    malformed = [
        f"    {entry['item']}: cost {entry.get('cost')!r} is none of {', '.join(COSTS)}"
        for entry in record.get("reach", [])
        if entry.get("cost") not in COSTS
    ] + [
        f"    {entry['item']}: no `why`"
        for table in ("reach", "reverse", "method", "kept", "foreign")
        for entry in record.get(table, [])
        if not entry.get("why")
    ]
    malformed += [
        f"    {entry['item']}: shared under {entry.get('operation')!r}, which no "
        "[[operation]] declares"
        for entry in shared
        if entry.get("operation") not in operations
    ]
    malformed += [
        f"    {entry['item']}: names an operation, and its cost is not `share`"
        for entry in reaches
        if entry.get("cost") != "share" and "operation" in entry
    ]
    malformed += [
        f"    operation {name}: nothing is shared under it"
        for name in operations
        if name not in {entry.get("operation") for entry in shared}
    ]
    malformed += [
        f"    {entry['item']}: kept to the rest of the crate, and the userland side reaches it"
        for entry in record.get("kept", [])
        if entry["item"] in census.reaches
    ]
    if malformed:
        failures.append("\n".join(["The record is malformed."] + malformed))

    changes = (
        differences("reach", recorded(record.get("reach", []), "item"), census.reaches)
        + differences("reverse", recorded(record.get("reverse", []), "item"), census.reverse)
        + differences("gate", recorded(record.get("gate", []), "path"), census.gates)
    )
    if changes:
        failures.append("\n".join(["The record and the tree disagree about the seam."] + changes))
    if census.refused:
        failures.append(
            "\n".join(
                [
                    "A layer names another, a module imports one across the seam whole, "
                    "or the shared machinery knows a layer; none is ever right."
                ]
                + [f"    {line}" for line in census.refused]
            )
        )

    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        print(
            "\nReach through the public API, or record the reach in tools/seam.toml "
            "under the operation it is part of, or as a copy. Where code moved, --rekey OLD=NEW re-keys the "
            "record to follow it.",
            file=sys.stderr,
        )
        if rekeying:
            print("tools/seam.toml is left as it was.", file=sys.stderr)
        return 1
    if rekeying:
        RECORD.write_text(text, encoding="utf-8")
        for line in rekeying.report("tools/seam.toml", text):
            print(line)

    def total(entries: list[dict]) -> tuple[int, int]:
        return sum(e.get("code", 0) for e in entries), sum(e.get("tests", 0) for e in entries)

    reach_code, reach_tests = total(record.get("reach", []))
    reverse_code, reverse_tests = total(record.get("reverse", []))
    gate_code, gate_tests = total(record.get("gate", []))
    print(
        f"{len(userland)} userland modules: {len(record.get('reach', []))} items reached "
        f"past the public API ({reach_code} in code, {reach_tests} in tests), "
        f"{census.public} public reaches, "
        f"{len(record.get('reverse', []))} reverse edges ({reverse_code} in code, "
        f"{reverse_tests} in tests), {gate_code + gate_tests} userland gates outside "
        f"({gate_code} in code, {gate_tests} in tests): unchanged."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
