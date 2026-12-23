#!/usr/bin/env python3
"""Render the interface the userland side of `provision` shares with the rest.

`tools/seam.toml` records what the userland side reaches past the public API.
The entries whose cost is `share` are one set of operations that both sides
use: a userland side that was a crate of its own would need each of them to be
public API. This renders that set as an interface, one line for each item and
each member, and `crates/ferroday-cage/shared-api.txt` is the committed result.
A line that changes or goes away between two releases is a break a crate built
on the set would have met, and a line that is only added is not.

The rest of the check is of the set's shape, so that a need a userland has next
can be met by an addition. Each of these fails:

- **Another crate's type in a signature.** Its version would become this
  crate's to promise. `[[foreign]]` in the record holds the ones there are,
  each with what would remove it.
- **A crate-private type in a signature that is not in the set itself.** The
  signature could not be written from outside.
- **An enum, or a struct with a field in the set, that is not
  `#[non_exhaustive]`.** A variant or a field could not be added.
- **A member no userland names.** A member the crate can see and only the rest
  of the crate uses is recorded under `[[kept]]`, or made private where it can
  be. The userland's use of a member is read as its name after a `.` or a `::`
  in the userland's source, which is what reading text can say: a name two types
  share may pass for either. A member recorded as kept that is not there fails
  too, as does an entry under `[[method]]` or `[[foreign]]` that names nothing.

It reads rustdoc's JSON, whose format changes with the compiler, so it reads
one format and refuses any other.

Usage:

    cargo +NIGHTLY rustdoc -p ferroday-cage --lib --all-features -- \\
        -Z unstable-options --output-format json --document-private-items
    python3 tools/shared-api.py target/doc/ferroday_cage.json \\
        > crates/ferroday-cage/shared-api.txt

It exits nonzero and writes no interface when a check fails.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rust_source import strip_comments  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
RECORD = REPO / "tools" / "seam.toml"
PROVISION = REPO / "crates" / "ferroday-cage" / "src" / "provision"

# The format this reads, as the pinned nightly writes it.
FORMAT = 60

# The crates whose types any interface may name.
STANDARD = {"std", "core", "alloc"}

# The auto traits a crate built on the set would come to rely on.
AUTO = {"Send", "Sync"}

# A name after a `.` or a `::`, which is how a member is named.
NAMED = re.compile(r"(?:\.|::)\s*([a-z_][A-Za-z0-9_]*)")


@dataclass
class Interface:
    """The set, read from rustdoc's JSON and the record."""

    doc: dict
    record: dict
    named: set[str]
    lines: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    foreign: set[tuple[str, str]] = field(default_factory=set)
    kept: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.index, self.paths = self.doc["index"], self.doc["paths"]
        self.crates = {int(n): c["name"] for n, c in self.doc["external_crates"].items()}
        self.root = self.index[str(self.doc["root"])]
        self.own: dict[str, list[str]] = {}
        for ident, path in self.paths.items():
            if path["crate_id"] == 0:
                self.own.setdefault("::".join(path["path"][1:]), []).append(ident)
        self.public: set[str] = set()
        self.publish(self.root)
        self.record_kept = {entry["item"] for entry in self.record.get("kept", [])}
        self.types: dict[str, str] = {}
        self.items: dict[str, str] = {}
        self.members: dict[str, tuple[str, dict]] = {}

    def publish(self, module: dict) -> None:
        """Collects what `module` makes public, by id, through its re-exports."""
        for ident in module["inner"]["module"]["items"]:
            item = self.index.get(str(ident))
            if item is None or item["visibility"] != "public":
                continue
            inner = item["inner"]
            target = str(ident)
            if "use" in inner:
                target = str(inner["use"]["id"])
                item = self.index.get(target)
            if target in self.public:
                continue
            self.public.add(target)
            if item is not None and "module" in item["inner"]:
                self.publish(item)

    # Names and types.

    def name(self, ident: object, written: str) -> str:
        """An item's path, this crate's from its root as the record writes it."""
        path = self.paths.get(str(ident))
        if path is None:
            return written
        return "::".join(path["path"][1:] if path["crate_id"] == 0 else path["path"])

    def arguments(self, args: dict | None) -> str:
        if not args:
            return ""
        if "parenthesized" in args:
            call = args["parenthesized"]
            out = f"({', '.join(self.type(t) for t in call['inputs'])})"
            return out + (f" -> {self.type(call['output'])}" if call["output"] else "")
        bracketed = args["angle_bracketed"]
        parts = []
        for arg in bracketed["args"]:
            if arg == "infer":
                parts.append("_")
            elif "lifetime" in arg:
                parts.append(arg["lifetime"])
            elif "type" in arg:
                parts.append(self.type(arg["type"]))
            else:
                parts.append(arg["const"]["expr"])
        for constraint in bracketed["constraints"]:
            binding = constraint["binding"]
            head = constraint["name"] + self.arguments(constraint["args"])
            if "equality" in binding:
                term = binding["equality"]
                value = self.type(term["type"]) if "type" in term else term["constant"]["expr"]
                parts.append(f"{head} = {value}")
            else:
                parts.append(f"{head}: {self.bounds(binding['constraint'])}")
        return f"<{', '.join(parts)}>" if parts else ""

    def binder(self, params: list[dict]) -> str:
        return f"for<{', '.join(p['name'] for p in params)}> " if params else ""

    def bound(self, bound: dict) -> str:
        if "outlives" in bound:
            return bound["outlives"]
        if "use" in bound:
            names = (next(iter(arg.values())) for arg in bound["use"])
            return f"use<{', '.join(names)}>"
        trait = bound["trait_bound"]
        mark = {"none": "", "maybe": "?", "maybe_const": "~const "}[trait["modifier"]]
        return mark + self.binder(trait["generic_params"]) + self.trait(trait["trait"])

    def bounds(self, bounds: list[dict]) -> str:
        return " + ".join(self.bound(b) for b in bounds)

    def trait(self, trait: dict) -> str:
        return self.name(trait["id"], trait["path"]) + self.arguments(trait["args"])

    def type(self, kind: object) -> str:
        if kind == "infer":
            return "_"
        assert isinstance(kind, dict)
        ((tag, inner),) = kind.items()
        if tag == "resolved_path":
            return self.name(inner["id"], inner["path"]) + self.arguments(inner["args"])
        if tag in ("generic", "primitive"):
            return inner
        if tag == "dyn_trait":
            out = " + ".join(
                [self.binder(t["generic_params"]) + self.trait(t["trait"]) for t in inner["traits"]]
                + ([inner["lifetime"]] if inner["lifetime"] else [])
            )
            return f"dyn {out}"
        if tag == "function_pointer":
            sig = inner["sig"]
            out = f"fn({', '.join(self.type(t) for _, t in sig['inputs'])})"
            out += f" -> {self.type(sig['output'])}" if sig["output"] else ""
            return self.binder(inner["generic_params"]) + out
        if tag == "tuple":
            return f"({', '.join(map(self.type, inner))}{',' if len(inner) == 1 else ''})"
        if tag == "slice":
            return f"[{self.type(inner)}]"
        if tag == "array":
            return f"[{self.type(inner['type'])}; {inner['len']}]"
        if tag == "impl_trait":
            return f"impl {self.bounds(inner)}"
        if tag == "raw_pointer":
            return f"*{'mut' if inner['is_mutable'] else 'const'} {self.type(inner['type'])}"
        if tag == "borrowed_ref":
            lifetime = f"{inner['lifetime']} " if inner["lifetime"] else ""
            held = self.type(inner["type"])
            if " + " in held and held.startswith(("dyn ", "impl ")):
                held = f"({held})"
            return f"&{lifetime}{'mut ' if inner['is_mutable'] else ''}{held}"
        if tag == "qualified_path":
            trait = f" as {self.trait(inner['trait'])}" if inner["trait"] else ""
            head = self.type(inner["self_type"])
            return f"{f'<{head}{trait}>' if trait else head}::{inner['name']}"
        raise SystemExit(f"rustdoc wrote a type this does not read: {tag}")

    def generics(self, generics: dict) -> tuple[str, str]:
        """The parameters, and the `where` clause."""
        params = []
        for param in generics["params"]:
            kind = param["kind"]
            if "lifetime" in kind:
                outlives = kind["lifetime"]["outlives"]
                params.append(param["name"] + (f": {' + '.join(outlives)}" if outlives else ""))
            elif "type" in kind:
                if not kind["type"]["is_synthetic"]:
                    bounds = self.bounds(kind["type"]["bounds"])
                    params.append(param["name"] + (f": {bounds}" if bounds else ""))
            else:
                params.append(f"const {param['name']}: {self.type(kind['const']['type'])}")
        where = []
        for predicate in generics["where_predicates"]:
            if "bound_predicate" in predicate:
                held = predicate["bound_predicate"]
                binder = self.binder(held["generic_params"])
                where.append(f"{binder}{self.type(held['type'])}: {self.bounds(held['bounds'])}")
            elif "lifetime_predicate" in predicate:
                held = predicate["lifetime_predicate"]
                where.append(f"{held['lifetime']}: {' + '.join(held['outlives'])}")
            else:
                raise SystemExit("rustdoc wrote a `where` this does not read")
        return (
            f"<{', '.join(params)}>" if params else "",
            f" where {', '.join(where)}" if where else "",
        )

    def function(self, path: str, item: dict, block: dict | None = None) -> str:
        """A function's signature. A member's is written on the type its `impl`
        block is for, with what the block asks of the type's parameters."""
        inner = item["inner"]["function"]
        params, where = self.generics(inner["generics"])
        if block is not None:
            path = f"{self.type(block['for'])}::{item['name']}"
            asked, asks = self.generics(block["generics"])
            held = [asks.removeprefix(" where ")] if asks else []
            if ":" in asked.replace("::", ""):
                held.insert(0, asked[1:-1])
            if held:
                where = " where " + ", ".join(held + ([where[7:]] if where else []))
        inputs = []
        for name, kind in inner["sig"]["inputs"]:
            written = self.type(kind)
            if name == "self":
                receivers = {"Self": "self", "&Self": "&self", "&mut Self": "&mut self"}
                inputs.append(receivers.get(written, f"self: {written}"))
            else:
                inputs.append(f"{name}: {written}")
        output = inner["sig"]["output"]
        header = "".join(
            f"{word} "
            for word in ("const", "async", "unsafe")
            if inner["header"][f"is_{word}"]
        )
        return (
            f"{header}fn {path}{params}({', '.join(inputs)})"
            + (f" -> {self.type(output)}" if output else "")
            + where
        )

    # The set.

    def visible(self, item: dict) -> bool:
        """Whether the userland side can name a member of this visibility."""
        seen = item["visibility"]
        if isinstance(seen, dict):
            return seen["restricted"]["path"] in ("::", "::provision")
        return seen in ("public", "crate")

    def inherent(self, item: dict) -> list[tuple[dict, dict]]:
        """A type's associated items, each with the `impl` block it is in."""
        ((_, inner),) = item["inner"].items()
        found = []
        for ident in inner["impls"]:
            block = self.index.get(str(ident))
            if block and block["inner"]["impl"]["trait"] is None:
                held = block["inner"]["impl"]
                found += [(self.index[str(i)], held) for i in held["items"]]
        return found

    def provided(self, item: dict) -> set[str]:
        """The names of what a type's trait impls give it."""
        ((_, inner),) = item["inner"].items()
        found = set()
        for ident in inner["impls"]:
            block = self.index.get(str(ident))
            if block and block["inner"]["impl"]["trait"] and not block["inner"]["impl"]["blanket_impl"]:
                items = (self.index.get(str(i)) for i in block["inner"]["impl"]["items"])
                found |= {each["name"] for each in items if each}
        return found

    def judge(self, where: str, inner: object) -> None:
        """Holds every type a signature names to the standard library's, the
        public API's or the set's."""
        if isinstance(inner, list):
            for each in inner:
                self.judge(where, each)
            return
        if not isinstance(inner, dict):
            return
        if "id" in inner and "path" in inner:
            ident = str(inner["id"])
            path = self.paths.get(ident)
            if path is None:
                self.problems.append(f"{where}: rustdoc says nothing of `{inner['path']}`")
            elif path["crate_id"] != 0:
                if self.crates[path["crate_id"]] not in STANDARD:
                    self.foreign.add((where, "::".join(path["path"])))
            elif ident not in self.public and ident not in self.types and ident not in self.items:
                self.problems.append(
                    f"{where} names `{'::'.join(path['path'][1:])}`, which is neither public "
                    "nor in the set"
                )
        for each in inner.values():
            self.judge(where, each)

    def place(self, path: str) -> None:
        """Finds what a recorded path names: a type, another item, or one
        member of a type."""
        found = self.own.get(path, [])
        for ident in found:
            kind = self.paths[ident]["kind"]
            (self.types if kind in ("struct", "enum") else self.items)[ident] = path
        if found:
            return
        owner, _, member = path.rpartition("::")
        for ident in self.own.get(owner, []):
            if member in self.provided(self.index[ident]):
                self.types[ident] = owner
                return
            for item, block in self.inherent(self.index[ident]):
                if item["name"] == member:
                    if ident in self.public:
                        self.members[str(item["id"])] = (path, block)
                    else:
                        self.types[ident] = owner
                    return
        self.problems.append(f"{path}: the crate holds no such item")

    def member(self, path: str, item: dict, block: dict | None = None) -> None:
        """One function, field, variant or associated constant."""
        inner = item["inner"]
        self.judge(path, inner)
        if "function" in inner:
            self.lines.append(self.function(path, item, block))
        elif "struct_field" in inner:
            self.lines.append(f"{path}: {self.type(inner['struct_field'])}")
        elif "assoc_const" in inner:
            self.lines.append(f"const {path}: {self.type(inner['assoc_const']['type'])}")
        else:
            raise SystemExit(f"{path}: a member this does not read: {next(iter(inner))}")

    def fields(self, path: str, idents: list) -> None:
        for ident in idents:
            if ident is not None:
                field_of = self.index[str(ident)]
                self.member(f"{path}::{field_of['name']}", field_of)

    def shape(self, path: str, item: dict) -> None:
        """A type: its own line, its members and what it implements."""
        ((kind, inner),) = item["inner"].items()
        open_ended = "non_exhaustive" in item["attrs"]
        params, where = self.generics(inner["generics"])
        self.judge(path, inner["generics"])
        mark = "#[non_exhaustive] " if open_ended else ""
        self.lines.append(f"{mark}{kind} {path}{params}{where}")
        members = []
        if kind == "enum":
            for ident in inner["variants"]:
                variant = self.index[str(ident)]
                name, held = f"{path}::{variant['name']}", variant["inner"]["variant"]["kind"]
                self.lines.append(name)
                if held != "plain":
                    each = held["tuple"] if "tuple" in held else held["struct"]["fields"]
                    self.fields(name, each)
            if not open_ended:
                self.problems.append(f"{path} is an enum that is not `#[non_exhaustive]`")
        else:
            held = inner["kind"]
            idents = [] if held == "unit" else held.get("tuple") or held["plain"]["fields"]
            seen = [self.index[str(i)] for i in idents if i is not None]
            seen = [(field_of, None) for field_of in seen if self.visible(field_of)]
            members += seen
            if seen and not open_ended:
                self.problems.append(f"{path} has fields and is not `#[non_exhaustive]`")
        members += [held for held in self.inherent(item) if self.visible(held[0])]
        for item_of, block in members:
            name = f"{path}::{item_of['name']}"
            if name in self.record_kept:
                self.kept.add(name)
                continue
            if item_of["name"] not in self.named:
                self.problems.append(
                    f"{name}: no userland names it; make it private, or record it under [[kept]]"
                )
            self.member(name, item_of, block)
        for ident in inner["impls"]:
            block = self.index.get(str(ident))
            if block is None or block["inner"]["impl"]["trait"] is None:
                continue
            held = block["inner"]["impl"]
            trait = held["trait"]["path"].rsplit("::", 1)[-1]
            if held["blanket_impl"] or trait == "StructuralPartialEq":
                continue
            if held["is_synthetic"] and trait not in AUTO:
                continue
            # An impl for another type that names this one is that type's.
            if not self.type(held["for"]).startswith(path):
                continue
            params, where = self.generics(held["generics"])
            negative = "!" if held["is_negative"] else ""
            self.lines.append(
                f"impl{params} {negative}{self.trait(held['trait'])} for {self.type(held['for'])}"
                f"{where}"
            )

    def read(self) -> None:
        shared = [e["item"] for e in self.record["reach"] if e["cost"] == "share"]
        for path in shared + [e["item"] for e in self.record.get("method", [])]:
            self.place(path)
        for ident, path in self.types.items():
            self.shape(path, self.index[ident])
        for ident, (path, block) in self.members.items():
            self.member(path, self.index[ident], block)
        for ident, path in self.items.items():
            item = self.index[ident]
            inner = item["inner"]
            if "function" in inner:
                self.member(path, item)
                continue
            self.judge(path, inner)
            if "constant" in inner:
                self.lines.append(f"const {path}: {self.type(inner['constant']['type'])}")
            elif "type_alias" in inner:
                params, where = self.generics(inner["type_alias"]["generics"])
                held = self.type(inner["type_alias"]["type"])
                self.lines.append(f"type {path}{params}{where} = {held}")
            else:
                raise SystemExit(f"{path}: an item this does not read: {next(iter(inner))}")
        for path in sorted(self.record_kept - self.kept):
            self.problems.append(f"[[kept]] {path}: the set has no such member to leave out")
        recorded = {(e["item"], e["type"]) for e in self.record.get("foreign", [])}
        for path, kind in sorted(self.foreign - recorded):
            self.problems.append(f"{path} names `{kind}`, another crate's type")
        for path, kind in sorted(recorded - self.foreign):
            self.problems.append(f"[[foreign]] {path}: its signature does not name `{kind}`")


def userland_names(userland: list[str]) -> set[str]:
    """Every name the userland side writes after a `.` or a `::`."""
    named: set[str] = set()
    for module in userland:
        for path in [PROVISION / f"{module}.rs", *(PROVISION / module).rglob("*.rs")]:
            if path.is_file():
                text = strip_comments(path.read_text(encoding="utf-8"))[0]
                named.update(NAMED.findall(text))
    return named


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    doc = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    if doc["format_version"] != FORMAT:
        print(
            f"rustdoc's JSON is format {doc['format_version']}, and this reads {FORMAT}: "
            "read what changed, then move FORMAT.",
            file=sys.stderr,
        )
        return 1
    record = tomllib.loads(RECORD.read_text(encoding="utf-8"))
    interface = Interface(doc, record, userland_names(record["userland"]))
    interface.read()
    if interface.problems:
        print("The shared set is not one a crate could be built on:", file=sys.stderr)
        for problem in sorted(set(interface.problems)):
            print(f"    {problem}", file=sys.stderr)
        return 1
    print("\n".join(sorted(set(interface.lines), key=lambda line: (ordering(line), line))))
    return 0


def ordering(line: str) -> tuple[str, int]:
    """Orders a type's lines together: the type, its members, then its impls."""
    if line.startswith("impl"):
        return re.sub(r"[< ].*", "", line.rsplit(" for ", 1)[1]), 1
    plain = line.removeprefix("#[non_exhaustive] ")
    named = re.sub(r"^(?:const |async |unsafe |fn |type |struct |enum )*", "", plain)
    named = re.sub(r"^([\w:]+)<[^(]*?>::", r"\1::", named)
    owner = re.match(r"[\w:]+", named)
    assert owner is not None
    return owner.group(0).rstrip(":"), 0


if __name__ == "__main__":
    sys.exit(main())
