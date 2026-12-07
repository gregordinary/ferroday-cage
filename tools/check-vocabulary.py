#!/usr/bin/env python3
"""Check that the shared vocabulary names what the tree holds.

`CONTRIBUTING.md`'s shared vocabulary is a table of questions the workspace
answers once, each with the item that answers it. A contributor searches it
before writing a helper, so a row is only as good as the path in it: a move or
a rename that leaves the table behind sends the next reader to a name that is
not there, and the second answer the table exists to prevent gets written.

This reads every name an answer writes as code and holds it to the crates'
source. A name is a path of identifiers, `provision::walk::by_path` or
`Rooted::read` or a bare `Scripted`, with a macro's `!` or a call's `()` after
it; anything else in code font, a flag or a file's name, is not a name and is
not read. Each name is one of three things:

- **The workspace's.** Some crate holds an item the path names: a module, a
  function, a type, a constant, a macro, or a type's member, which is a
  method, an associated item, a variant or a field. A path need not start at a
  crate's root. `tar::read_failure` names `provision::tar::read_failure`, as
  the code in `provision` writes it, so a path is held to end at an item and
  to pass through the modules and the type it spells on the way. A `use`
  rebinds a name wherever it is written, so `provision::remove_tree` names the
  function its module re-exports, and a test suite's `common::scratch_dir`
  names the testkit's. A bare name is the workspace's when any crate holds an
  item or a member of that name: which one, the row's own words say.
- **Another crate's.** The path starts with the name of a crate a manifest
  depends on, or with `std`, `core` or `alloc`. These are not read further.
- **Recorded as outside the workspace.** `tools/vocabulary.toml` lists every
  other name an answer writes: the kernel's constants, the standard library's
  traits, a dependency's item written without its crate. A name it lists that
  no answer writes, or that the workspace holds after all, fails too, so the
  record cannot outlive what it records.

Any other name fails, with the question of the row that writes it.

The table's form is checked with its names: every table of the section opens
with the question and answer header, every row has those two cells, and no
question is asked twice.

How the source is read. `tools/rust_modules.py` gives each crate's modules and
the names each `use` binds; the items are read here, from each file with its
comments removed and its literals blanked, tests included, since rows name the
tests' helpers too. An item is what a module's own level declares, and a member
what an `impl`, a `trait`, an `enum` or a `struct` declares one level in. Three
crate trees are read for each package: its `src`, its `tests` (a suite that is
a directory of its own is a crate; the flat ones are read as one, each file a
module, which is how they name `common`), and its `examples`.

What it cannot see. An item a macro's expansion declares is not in the source
as an item, so a row naming one needs it recorded. Members are kept by the
type's name alone, so two types of one name in a crate share them. And a path
that resolves is not thereby the right answer to its question: that is the
table's to say and a reviewer's to read.

Each run first holds the reading to the cases in `CASES`, and reads nothing
when one of them comes out wrong.

Usage:

    python3 tools/check-vocabulary.py

Exits non-zero, naming every name it could not place.
"""

from __future__ import annotations

import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

# The shared readers sit beside this script, which names its own directory
# rather than relying on the interpreter to, since `python3 -I` does not. A run
# leaves no bytecode behind it.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rust_modules  # noqa: E402
from rust_modules import USE, Module, Source, Tree, inline_spans, use_tree  # noqa: E402
from rust_source import strip_comments  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
TABLE = REPO / "CONTRIBUTING.md"
RECORD = REPO / "tools" / "vocabulary.toml"

# The section of `CONTRIBUTING.md` the table is in, to the next section of its
# level or above.
HEADING = "### The shared vocabulary"

# The crates every crate can name without a manifest saying so.
BUILT_IN = ("std", "core", "alloc")

# The cells every table of the section opens with.
HEADER = ["The question", "The answer"]

IDENT = r"[A-Za-z_][A-Za-z0-9_]*"

# A name: a path, then a macro's `!` or a call's `()`, then any fields or
# methods reached through a value of it, which are not read.
NAME = re.compile(rf"({IDENT}(?:::{IDENT})*)(!)?(?:\(\))?(?:\.{IDENT}(?:\(\))?)*")

# What an item's declaration opens with, after its attributes: its visibility,
# the qualifiers a function takes, the keyword, and the name.
ITEM = re.compile(
    r"(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(?:(?:default|const|async|unsafe|extern)\s+)*"
    rf"(fn|struct|enum|union|trait|type|const|static|mod)\s+(?:mut\s+)?({IDENT})"
)

# A macro's definition, an `impl` block's opening, and a field's or a variant's
# name after its visibility.
MACRO = re.compile(rf"macro_rules\s*!\s*({IDENT})")
IMPL = re.compile(r"(?:unsafe\s+)?impl\b")
FIELD = re.compile(rf"(?:pub(?:\s*\([^)]*\))?\s+)?({IDENT})\b")

# One attribute, with any brackets inside it matched one level deep.
ATTRIBUTE = re.compile(r"#!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\s*")


@dataclass
class Frame:
    """A brace the reading is inside: what opened it, the name it declares,
    and how deep in parentheses and brackets its opening was."""

    kind: str
    name: str | None
    nested: int


@dataclass
class Items:
    """What one crate declares."""

    # module -> the items its own level declares
    declared: dict[Module, set[str]] = field(default_factory=dict)
    # a type's or a trait's name -> its members
    members: dict[str, set[str]] = field(default_factory=dict)
    macros: set[str] = field(default_factory=set)


def without_attributes(text: str) -> str:
    """`text` from the first thing in it that is not an attribute."""
    text = text.strip()
    while match := ATTRIBUTE.match(text):
        text = text[match.end() :]
    return text


def implemented(header: str) -> str | None:
    """The type an `impl` block is for, by its name alone: the last segment
    of the path after `for`, or of the path the block opens with."""
    text = header[IMPL.match(header).end() :].strip()
    if text.startswith("<"):
        text = text[closing_angle(text) + 1 :].strip()
    depth = 0
    for match in re.finditer(r"<|(?<!-)>|\bfor\b", text):
        if match.group() == "<":
            depth += 1
        elif match.group() == ">":
            depth -= 1
        elif depth == 0:
            text = text[match.end() :].strip()
            break
    text = re.sub(r"^(?:&\s*(?:'\w+\s+)?(?:mut\s+)?|dyn\s+)+", "", text)
    named = re.match(rf"(?:{IDENT}::)*({IDENT})", text)
    return named.group(1) if named else None


def closing_angle(text: str) -> int:
    """Where the angle bracket `text` opens with closes."""
    depth = 0
    for at, char in enumerate(text):
        if char == "<":
            depth += 1
        elif char == ">" and text[at - 1 : at] != "-":
            depth -= 1
            if depth == 0:
                return at
    return len(text) - 1


def read_items(items: Items, module: Module, shape: str) -> None:
    """Reads into `items` what a file declares, `shape` being the file with
    its comments removed and its literals blanked."""
    frames: list[Frame] = []

    def scope() -> Module | None:
        """The module the reading is at the level of, or `None` inside
        anything that is not a module."""
        if any(frame.kind != "mod" for frame in frames):
            return None
        return module + tuple(frame.name for frame in frames)

    def holder() -> Frame | None:
        """The type or trait whose members the reading is at the level of."""
        if not frames or any(frame.kind != "mod" for frame in frames[:-1]):
            return None
        last = frames[-1]
        return last if last.kind != "mod" and last.name else None

    def lists_fields() -> bool:
        held = holder()
        return held is not None and held.kind in ("enum", "struct")

    def declares(text: str, opens: bool) -> tuple[str, str | None]:
        """Records what the declaration `text` names, and says what the brace
        it opens holds, when it opens one."""
        text = without_attributes(text)
        if macro := MACRO.match(text):
            items.macros.add(macro.group(1))
            return "other", None
        if IMPL.match(text):
            return ("impl", implemented(text)) if opens else ("other", None)
        held = holder()
        if item := ITEM.match(text):
            kind, name = item.group(1), item.group(2)
            where = scope()
            if where is not None:
                items.declared.setdefault(where, set()).add(name)
            elif held and held.kind in ("impl", "trait"):
                items.members.setdefault(held.name, set()).add(name)
            if opens and kind in ("mod", "trait", "enum"):
                return kind, name
            if opens and kind in ("struct", "union"):
                return "struct", name
            return "other", None
        if lists_fields() and (named := FIELD.match(text)):
            items.members.setdefault(held.name, set()).add(named.group(1))
        return "other", None

    start = nested = 0
    for at, char in enumerate(shape):
        if char in "([":
            nested += 1
        elif char in ")]":
            nested -= 1
        elif char == "<" and lists_fields() and "<" not in (shape[at - 1 : at], shape[at + 1 : at + 2]):
            nested += 1
        elif char == ">" and lists_fields() and shape[at - 1 : at] != "-":
            nested = max(nested - 1, 0)
        elif char == "{":
            kind, name = declares(shape[start:at], True)
            frames.append(Frame(kind, name, nested))
            start, nested = at + 1, 0
        elif char == "}":
            if frames:
                if lists_fields():
                    declares(shape[start:at], False)
                nested = frames.pop().nested
            start = at + 1
        elif nested == 0 and (char == ";" or (char == "," and lists_fields())):
            declares(shape[start:at], False)
            start = at + 1


@dataclass
class Crate:
    """One crate tree: its modules and bindings, and what it declares."""

    name: str
    tree: Tree = field(default_factory=Tree)
    items: Items = field(default_factory=Items)
    # module -> name -> the workspace crate and the path in it a `use` binds
    borrowed: dict[Module, dict[str, tuple[str, list[str]]]] = field(default_factory=dict)
    # name -> the modules it is a child of, bound in, or declared in
    homes: dict[str, set[Module]] = field(default_factory=dict)
    member_names: set[str] = field(default_factory=set)


def read_crate(name: str, texts: dict[Module, tuple[Path, str]], libraries: set[str]) -> Crate:
    """The crate `texts` are the files of, each by its module. `libraries` are
    the names a `use` reaches the workspace's other crates by."""
    crate = Crate(name)
    sources = []
    for module, (path, text) in texts.items():
        kept, shape = strip_comments(text)
        sources.append(Source(path, module, kept, kept))
        read_items(crate.items, module, shape)
    rust_modules.bind(crate.tree, sources)
    for source in sources:
        spans = inline_spans(source.whole)
        for declaration in USE.finditer(source.whole):
            module = crate.tree.scope(source, declaration.start(), spans)
            for segments, bound in use_tree(declaration.group(2)):
                if bound != "*" and segments and segments[0] in libraries and segments[0] != name:
                    crate.borrowed.setdefault(module, {})[bound] = (segments[0], segments[1:])
    for module in crate.tree.modules:
        if module:
            crate.homes.setdefault(module[-1], set()).add(module[:-1])
    for table in (crate.tree.bindings, crate.borrowed, crate.items.declared):
        for module, names in table.items():
            for bound in names:
                crate.homes.setdefault(bound, set()).add(module)
    crate.member_names = set().union(*crate.items.members.values())
    return crate


@dataclass
class Workspace:
    """Every crate tree read, and the names that are other crates'."""

    crates: list[Crate]
    libraries: dict[str, Crate]
    foreign: set[str]

    def declares(self, crate: Crate, module: Module, item: str, depth: int = 0) -> bool:
        """Whether `module` holds `item`, itself or through a glob import."""
        if item in crate.items.declared.get(module, ()):
            return True
        return depth < 4 and any(
            self.declares(crate, imported, item, depth + 1)
            for imported in crate.tree.globs.get(module, [])
            if imported != module
        )

    def reaches(self, crate: Crate, path: list[str], macro: bool, depth: int = 0) -> bool:
        """Whether `path`, read from the root of `crate`, ends at something
        the crate holds, through any `use` that rebinds a name on the way."""
        module: Module = ()
        at = 0
        while at < len(path):
            step = module + (path[at],)
            if step in crate.tree.modules:
                module, at = step, at + 1
                continue
            if depth < 16:
                bound = crate.tree.bindings.get(module, {}).get(path[at])
                if bound is not None and bound[0] != list(module) + [path[at]]:
                    return self.reaches(crate, bound[0] + path[at + 1 :], macro, depth + 1)
                lent = crate.borrowed.get(module, {}).get(path[at])
                if lent is not None and lent[0] in self.libraries:
                    lender, rest = self.libraries[lent[0]], lent[1] + path[at + 1 :]
                    return self.reaches(lender, rest, macro, depth + 1)
            break
        rest = path[at:]
        if macro:
            return len(rest) == 1 and rest[0] in crate.items.macros
        if not rest:
            return True
        if not self.declares(crate, module, rest[0]):
            return False
        members = crate.items.members.get(rest[0], ())
        return len(rest) == 1 or (len(rest) == 2 and rest[1] in members)

    def holds(self, path: list[str], macro: bool) -> bool:
        """Whether some crate holds what `path` names, wherever in the crate
        the path starts."""
        if len(path) == 1:
            name = path[0]
            if macro:
                return any(name in crate.items.macros for crate in self.crates)
            return name in self.libraries or any(
                name in crate.homes or name in crate.member_names for crate in self.crates
            )
        if path[0] in self.libraries and self.reaches(self.libraries[path[0]], path[1:], macro):
            return True
        return any(
            self.reaches(crate, list(start) + path, macro)
            for crate in self.crates
            for start in crate.homes.get(path[0], ())
        )

    def is_foreign(self, path: list[str]) -> bool:
        return path[0] in self.foreign


def crate_texts(root: Path, apart_from: tuple[Path, ...] = ()) -> dict[Module, tuple[Path, str]]:
    """Every Rust file beneath `root`, by the module it is, leaving out the
    files beneath the directories `apart_from` names."""
    files = [
        path
        for path in sorted(root.rglob("*.rs"))
        if not any(apart in path.parents for apart in apart_from)
    ]
    return {
        rust_modules.module_of(path, root): (path, path.read_text(encoding="utf-8"))
        for path in files
    }


def read_workspace() -> Workspace:
    """Every crate tree under `crates/`, and the manifests' dependencies."""
    packages = sorted(manifest.parent for manifest in REPO.glob("crates/*/Cargo.toml"))
    libraries = {package.name.replace("-", "_") for package in packages}
    foreign = set(BUILT_IN)
    for manifest in [REPO / "Cargo.toml"] + [package / "Cargo.toml" for package in packages]:
        foreign |= dependencies(tomllib.loads(manifest.read_text(encoding="utf-8")))
    crates, named = [], {}
    for package in packages:
        library = package.name.replace("-", "_")
        named[library] = read_crate(library, crate_texts(package / "src"), libraries)
        crates.append(named[library])
        tests = package / "tests"
        suites = tuple(sorted(path.parent for path in tests.glob("*/main.rs")))
        for suite in suites:
            crates.append(read_crate(f"{library} tests/{suite.name}", crate_texts(suite), libraries))
        for name, root in ((f"{library} tests", tests), (f"{library} examples", package / "examples")):
            if texts := crate_texts(root, apart_from=suites):
                crates.append(read_crate(name, texts, libraries))
    return Workspace(crates, named, foreign - libraries)


def dependencies(manifest: dict) -> set[str]:
    """The name every dependency table of `manifest` gives a crate, as code
    writes it."""
    found = set()
    tables = [manifest, manifest.get("workspace", {})] + list(manifest.get("target", {}).values())
    for table in tables:
        for key in ("dependencies", "dev-dependencies", "build-dependencies"):
            found |= {name.replace("-", "_") for name in table.get(key, {})}
    return found


@dataclass
class Row:
    """One row of the table."""

    line: int
    question: str
    answer: str


def read_table(text: str) -> tuple[list[Row], list[str]]:
    """The section's rows, and what is wrong with the form of its tables."""
    if text.count(f"\n{HEADING}\n") != 1:
        return [], [f"CONTRIBUTING.md has no one section headed {HEADING!r}."]
    lines = text.split("\n")
    first = lines.index(HEADING) + 1
    level = len(HEADING) - len(HEADING.lstrip("#"))
    last = next(
        (at for at in range(first, len(lines)) if re.match(rf"#{{1,{level}}} ", lines[at])),
        len(lines),
    )
    rows, problems, seen = [], [], {}
    in_table = False
    for at in range(first, last):
        line = lines[at]
        if not line.startswith("|"):
            in_table = False
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split(" | ")]
        if not in_table:
            in_table = True
            separator = lines[at + 1] if at + 1 < last else ""
            if cells != HEADER or not re.fullmatch(r"\|\s*-+\s*\|\s*-+\s*\|", separator.strip()):
                problems.append(
                    f"line {at + 1}: a table that does not open with the question and answer header."
                )
            continue
        if re.fullmatch(r"\|[\s|-]*\|", line.strip()):
            continue
        if len(cells) != 2:
            problems.append(
                f"line {at + 1}: a row of {len(cells)} cells, where a row is a question and its answer."
            )
            continue
        if cells[0] in seen:
            problems.append(
                f"line {at + 1}: the question of line {seen[cells[0]]} asked again: {cells[0]}"
            )
        seen[cells[0]] = at + 1
        rows.append(Row(at + 1, cells[0], cells[1]))
    if not rows and not problems:
        problems.append("The shared vocabulary has no rows.")
    return rows, problems


def names_in(answer: str) -> list[tuple[str, list[str], bool]]:
    """Every name `answer` writes as code: as written, its path, and whether
    it is a macro's."""
    found = []
    for written in re.findall(r"`([^`]+)`", answer):
        if name := NAME.fullmatch(written):
            found.append((written, name.group(1).split("::"), name.group(2) is not None))
    return found


def recorded(record: dict) -> tuple[dict[str, str], list[str]]:
    """Each name the record lists as outside the workspace, with whose it is,
    and what is wrong with the record's form."""
    names, problems = {}, []
    for entry in record.get("outside", []):
        whose = entry.get("whose")
        if not whose or not entry.get("names"):
            problems.append("tools/vocabulary.toml: an entry without `whose` or without `names`.")
            continue
        for name in entry["names"]:
            if name in names:
                problems.append(f"tools/vocabulary.toml: {name!r} is recorded twice.")
            names[name] = whose
    return names, problems


def check(
    workspace: Workspace, rows: list[Row], outside: dict[str, str]
) -> tuple[list[str], dict[str, int]]:
    """What is wrong between the rows, the workspace and the record, and how
    many names were placed where."""
    problems = []
    counts = {"ours": 0, "foreign": 0, "outside": 0}
    used = set()
    for row in rows:
        for written, path, macro in names_in(row.answer):
            if workspace.holds(path, macro):
                counts["ours"] += 1
                if written in outside:
                    used.add(written)
                    problems.append(
                        f"tools/vocabulary.toml records `{written}` as {outside[written]}, "
                        "and the workspace holds it: take it out of the record."
                    )
            elif workspace.is_foreign(path):
                counts["foreign"] += 1
            elif written in outside:
                counts["outside"] += 1
                used.add(written)
            else:
                problems.append(
                    f"line {row.line}: `{written}` names nothing the workspace holds.\n"
                    f"    {row.question}"
                )
    for name in sorted(set(outside) - used):
        problems.append(
            f"tools/vocabulary.toml records `{name}`, which no answer writes: "
            "take it out of the record."
        )
    return problems, counts


# Crates the reading must place names in, each a set of files by module, the
# names that must be the workspace's and the names that must not be. The crate
# is `one`; `two` is a second, holding `lent` and a macro.
CASES = [
    (
        "an item at each level it can be declared at",
        {
            "": """
                pub mod a;
                pub(crate) const LIMIT: [u8; 4] = [0; 4];
                static mut COUNT: u32 = 0;
                pub type Short = a::Long;
                pub const unsafe extern "C" fn raw() {}
                mod inline {
                    pub fn inner() {
                        fn local() {}
                        struct Local;
                    }
                }
                macro_rules! shout { () => {}; }
                """,
            "a": """
                #[derive(Debug)]
                pub struct Long<T> where T: Copy {
                    pub first: Vec<(T, T)>,
                    second: std::collections::HashMap<u8, T>,
                    third: T,
                }
                pub struct Pair(pub u8, pub u8);
                pub union Either { left: u8, right: i8 }
                """,
        },
        ["LIMIT", "COUNT", "Short", "raw", "a::Long", "one::a::Long", "inline::inner", "one::inline",
         "Long::first", "a::Long::second", "Long::third", "a::Pair", "Either::right", "shout!", "one"],
        ["local", "Local", "inline::local", "Long::fourth", "a::Short", "b::Long", "Long::first::x",
         "T", "u8", "shout", "LIMIT!", "one::Long"],
    ),
    (
        "the members an impl, a trait and an enum declare",
        {
            "": """
                pub enum Shape {
                    #[default]
                    Empty,
                    Round(u32),
                    Wide { across: u32 },
                    Shifted = 1 << 4,
                    Last,
                }
                pub trait Draw {
                    const SIDES: u32;
                    type Canvas;
                    fn draw(&self);
                    fn outline(&self) {}
                }
                impl<T: Copy> Draw for Holder<T> {
                    const SIDES: u32 = 1;
                    type Canvas = ();
                    fn draw(&self) { let _ = Inner { value: 1 }; }
                }
                impl Shape {
                    pub const fn area(&self) -> u32 { match self { Shape::Empty => 0, _ => 1 } }
                }
                unsafe impl Send for &'static dyn Draw {}
                pub struct Holder<T>(T);
                struct Inner { value: u8 }
                """,
        },
        ["Shape::Empty", "Shape::Round", "Shape::Wide", "Shape::Shifted", "Shape::Last", "Shape::area",
         "Draw::draw", "Draw::outline", "Draw::Canvas", "Draw::SIDES", "Holder::draw", "Holder::Canvas",
         "Inner::value", "area"],
        ["Shape::across", "across", "Shape::u32", "Holder::area", "Shape::draw", "Draw::area", "Inner::Inner"],
    ),
    (
        "a path through a re-export, a rebinding and another crate",
        {
            "": """
                mod deep;
                pub(crate) use deep::kept::{Kept, helper as renamed};
                pub use two::lent::Lent;
                use two::lent as borrowed;
                """,
            "deep": """
                pub(crate) mod kept;
                """,
            "deep::kept": """
                pub(crate) struct Kept;
                impl Kept { pub(crate) fn new() -> Self { Kept } }
                pub(crate) fn helper() {}
                """,
        },
        ["one::Kept", "Kept::new", "one::Kept::new", "one::renamed", "kept::helper", "deep::kept::Kept",
         "one::Lent", "Lent::given", "one::Lent::given", "borrowed::Lent", "two::lent::Lent::given",
         "two::lent::lend!", "lend!", "two"],
        ["one::helper", "deep::Kept", "one::Lent::taken", "one::kept", "two::Lent", "two::lent::Kept",
         "two::lent::given!"],
    ),
]

# The second crate of every case.
TWO = {
    "": "pub mod lent;",
    "lent": """
        pub struct Lent;
        impl Lent { pub fn given(&self) {} }
        macro_rules! lend { () => {}; }
        """,
}


def self_test() -> list[str]:
    """Every case the reading places wrong, described."""
    import textwrap

    def crate(name: str, files: dict[str, str]) -> Crate:
        texts = {
            (tuple(module.split("::")) if module else ()): (
                Path(f"<{name}: {module or 'crate'}>"),
                textwrap.dedent(text),
            )
            for module, text in files.items()
        }
        return read_crate(name, texts, {"one", "two"})

    failures = []
    for name, files, ours, not_ours in CASES:
        one, two = crate("one", files), crate("two", TWO)
        workspace = Workspace([one, two], {"one": one, "two": two}, set(BUILT_IN))
        for written, expected in [(w, True) for w in ours] + [(w, False) for w in not_ours]:
            found = names_in(f"`{written}`")
            if len(found) != 1:
                failures.append(f"{name}: `{written}` is not read as a name")
            elif workspace.holds(found[0][1], found[0][2]) != expected:
                placed = "not the workspace's" if expected else "the workspace's"
                failures.append(f"{name}: `{written}` read as {placed}")
    table = "\n".join(
        ["", HEADING, "", "| The question | The answer |", "| --- | --- |", "| One? | `a` |"]
        + ["| One? | `b` | c |", "", "| Two? | `a` |", "", "## Next", "| Three? | `a` |"]
    )
    rows, problems = read_table(table)
    if [row.question for row in rows] != ["One?"] or len(problems) != 2:
        failures.append(f"the table's form: read {len(rows)} rows and {len(problems)} problems")
    written = [name[0] for name in names_in("`a::b()`, `--flag`, `c!`, `d.e`, `f/g`, `H::I.j()`")]
    if written != ["a::b()", "c!", "d.e", "H::I.j()"]:
        failures.append("the names an answer writes are read wrong")
    return failures


def main() -> int:
    if len(sys.argv) > 1:
        print(__doc__, file=sys.stderr)
        return 2
    problems = self_test()
    if problems:
        print("The reading places names it must place wrong:", file=sys.stderr)
        for problem in problems:
            print(f"    {problem}", file=sys.stderr)
        return 1
    rows, problems = read_table(TABLE.read_text(encoding="utf-8"))
    outside, wrong = recorded(tomllib.loads(RECORD.read_text(encoding="utf-8")))
    problems += wrong
    found, counts = check(read_workspace(), rows, outside)
    problems += found
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        print(
            "\nName the item where it is now, or record a name that is not the "
            "workspace's in tools/vocabulary.toml with whose it is.",
            file=sys.stderr,
        )
        return 1
    total = sum(counts.values())
    print(
        f"{len(rows)} rows, {total} names in their answers: {counts['ours']} the workspace's, "
        f"{counts['foreign']} another crate's, {counts['outside']} recorded as outside it."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
