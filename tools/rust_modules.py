"""A crate's modules and the names each binds, as the workspace's tools read them.

`tools/check-seam.py` resolves every path one side of a boundary spells to the
item it names, and `tools/check-vocabulary.py` resolves every path the shared
vocabulary names to an item that exists. Both mean the same thing by a module
and by what a `use` binds in it. This is that one reading, so the two tools
cannot come to disagree about it.

A crate is read from its source files alone. A file's module is its path from
the crate's root file; a module declared inline, with a body, is one too. Every
`use` declaration binds a name in the module it is written in, whatever its
visibility: a grouped or aliased tree binds each of its names, and a glob is
kept as the module it imports every name of. A path is then resolved step by
step from the crate root, through any `use` that rebinds a name on the way.

What it does not read: a macro's expansion, a path another crate's name starts,
and a `use` inside a function body, which binds its names there alone.
"""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass, field
from pathlib import Path

from rust_source import strip_comments

# A `use` declaration, whatever its visibility, up to the semicolon that ends
# it; a grouped one spans lines. Anchored at the start of a line, where
# `cargo fmt` puts every declaration, so the word in a string is not one. The
# visibility is captured, since a `pub` one is a re-export.
USE = re.compile(r"^[ \t]*(pub(?:\([^)]*\))?[ \t]+)?use[ \t]+([^;]*);", re.S | re.M)

# A module declared inline, with a body.
INLINE = re.compile(r"\bmod[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\{")

# The tokens a `use` tree is written in.
TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|::|[{},*]")

Module = tuple[str, ...]


def module_of(path: Path, root: Path) -> Module:
    """The module a source file defines, as its path from the crate root:
    `root` is the directory the crate's root file is in."""
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts[-1] in ("lib", "main", "mod"):
        parts.pop()
    return tuple(parts)


def use_tree(tree: str) -> list[tuple[list[str], str]]:
    """Every path a `use` tree names, with the name it binds.

    `crate::{IdentityMap, provision::{self, Fetch as F}}` names three paths,
    binding `IdentityMap`, `provision` and `F`. A glob keeps its prefix and
    binds `*`.
    """
    tokens = TOKEN.findall(tree)

    def subtree(at: int, prefix: list[str]) -> tuple[list[tuple[list[str], str]], int]:
        segments = list(prefix)
        while at < len(tokens):
            token = tokens[at]
            if token == "{":
                at += 1
                paths: list[tuple[list[str], str]] = []
                while at < len(tokens) and tokens[at] != "}":
                    found, at = subtree(at, segments)
                    paths += found
                    if at < len(tokens) and tokens[at] == ",":
                        at += 1
                return paths, at + 1
            if token == "*":
                return [(segments, "*")], at + 1
            if token != "self":
                segments.append(token)
            at += 1
            if at < len(tokens) and tokens[at] == "::":
                at += 1
                continue
            name = segments[-1] if segments else ""
            if at + 1 < len(tokens) and tokens[at] == "as":
                name = tokens[at + 1]
                at += 2
            return [(segments, name)], at
        return [(segments, segments[-1] if segments else "")], at

    return subtree(0, [])[0]


@functools.cache
def read(text: str) -> tuple[str, str]:
    """`text` without comments, and the same with every literal blanked."""
    return strip_comments(text)


@functools.cache
def inline_spans(text: str) -> list[tuple[int, int, str]]:
    """Where each inline module of `text` begins and ends, and its name."""
    shape = read(text)[1]
    spans = []
    for match in INLINE.finditer(shape):
        depth, at = 0, match.end() - 1
        while at < len(shape):
            if shape[at] == "{":
                depth += 1
            elif shape[at] == "}":
                depth -= 1
                if depth == 0:
                    break
            at += 1
        spans.append((match.start(), at, match.group(1)))
    return spans


@dataclass
class Source:
    """One file, read whole and without its tests."""

    path: Path
    module: Module
    whole: str
    built: str


@dataclass
class Tree:
    """A crate's modules and the names each binds."""

    modules: set[Module] = field(default_factory=set)
    # module -> name -> (absolute target, whether a `pub use` binds it)
    bindings: dict[Module, dict[str, tuple[list[str], bool]]] = field(default_factory=dict)
    # module -> the modules a glob `use` imports every name of
    globs: dict[Module, list[Module]] = field(default_factory=dict)

    def scope(self, source: Source, at: int, spans: list[tuple[int, int, str]]) -> Module:
        """The module the code of `source` at `at` is in, `spans` being its
        inline modules."""
        inner = [name for start, end, name in spans if start <= at <= end]
        return source.module + tuple(inner)

    def absolute(self, segments: list[str], module: Module) -> list[str] | None:
        """`segments`, written in `module`, as a path from the crate root, or
        `None` for one another crate's or a local name starts."""
        if not segments:
            return None
        head = segments[0]
        if head == "crate":
            return segments[1:]
        if head == "self":
            return list(module) + segments[1:]
        if head == "super":
            climbs = 0
            while climbs < len(segments) and segments[climbs] == "super":
                climbs += 1
            if climbs > len(module):
                return None
            return list(module[: len(module) - climbs]) + segments[climbs:]
        named = self.lookup(module, head)
        return None if named is None else named + segments[1:]

    def lookup(self, module: Module, name: str, depth: int = 0) -> list[str] | None:
        """What `name` means where `module`'s code uses it bare: a child
        module, a name a `use` binds, or one a glob import brings in."""
        if module + (name,) in self.modules:
            return list(module) + [name]
        bound = self.bindings.get(module, {}).get(name)
        if bound is not None:
            return bound[0]
        if depth < 4:
            for imported in self.globs.get(module, []):
                if imported != module:
                    found = self.lookup(imported, name, depth + 1)
                    if found is not None:
                        return found
        return None

    def resolve(self, path: list[str], depth: int = 0) -> tuple[Module, str | None, str | None]:
        """The module, item and member `path` names, through any `use` that
        rebinds a name on the way."""
        module: Module = ()
        at = 0
        while at < len(path):
            step = module + (path[at],)
            if step in self.modules:
                module, at = step, at + 1
                continue
            bound = self.bindings.get(module, {}).get(path[at])
            if bound is not None and depth < 16 and bound[0] != list(module) + [path[at]]:
                return self.resolve(bound[0] + path[at + 1 :], depth + 1)
            break
        item = path[at] if at < len(path) else None
        member = path[at + 1] if at + 1 < len(path) else None
        return module, item, member


def bind(tree: Tree, sources: list[Source]) -> None:
    """Reads into `tree` every module `sources` declare and every name a `use`
    of theirs binds."""
    tree.modules.add(())
    for source in sources:
        tree.modules.add(source.module)
        for start, end, name in inline_spans(source.whole):
            spans = [span for span in inline_spans(source.whole) if span[0] < start <= span[1]]
            tree.modules.add(source.module + tuple(n for _, _, n in spans) + (name,))
    # Bindings in two passes, so a `use` can lean on a module another declares.
    for _ in range(2):
        for source in sources:
            spans = inline_spans(source.whole)
            for declaration in USE.finditer(source.whole):
                module = tree.scope(source, declaration.start(), spans)
                exported = (declaration.group(1) or "").strip() == "pub"
                for segments, name in use_tree(declaration.group(2)):
                    target = tree.absolute(segments, module)
                    if not target and not (name == "*" and segments == ["crate"]):
                        continue
                    if name == "*":
                        imported = tree.resolve(target or [])[0]
                        if imported not in tree.globs.setdefault(module, []):
                            tree.globs[module].append(imported)
                        continue
                    tree.bindings.setdefault(module, {})[name] = (target, exported)
