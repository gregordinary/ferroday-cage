"""Re-keying a census record after code moves.

`tools/idioms.toml` keys each site by the file it is in, and `tools/seam.toml`
keys each userland gate by its file and each reach and reverse edge by the
module path of the item it names. Moving code changes those keys while what
they count stays the same, so both checks would report a site gone from one key
and new at another. `--rekey OLD=NEW`, which both take, rewrites the record to
follow the move instead:

- **A file** (a key with a `/`): each entry recorded for `OLD` is replaced by
  one entry per file its count is now found in, each with the entry's `why`:
  what stays in `OLD`, and what arrived in each `NEW`. A file split into several
  names each destination, `--rekey a.rs=b.rs --rekey a.rs=c.rs`.
- **A module path** (a key without one): each `item` that is `OLD`, or is
  beneath it, has that part replaced by `NEW`.

A key is never inferred from the census, since a file split in three cannot be
told apart from one site gone and three new. What is checked instead is that the
moves named account for the change exactly. What left `OLD` must equal what
arrived in its destinations, so a site that is new in a destination is not taken
in with the moved ones. A destination already recorded for the same entry is
refused, since one count cannot carry two reasons, and so is a destination named
for two files. The rewritten record then goes through the check, and is written
only if the check passes.

The rewrite is textual. Each entry keeps its comments, its `why` and its place in
the file. A `why` is prose and is not rewritten, so the run lists each one that
names an old key, and each entry split into several, whose pieces all carry the
whole of the old `why`, for whoever made the move to read.
"""

from __future__ import annotations

import re
import textwrap
from dataclasses import dataclass, field

# A table's header, which opens each entry of a record.
HEADER = re.compile(r"^\[\[([^\]]+)\]\]\s*$", re.M)

# A `why`, in either of the string forms the records use.
WHY = re.compile(r'^why = (?:"""(.*?)"""|"((?:[^"\\]|\\.)*)")', re.S | re.M)

# Files whose name says nothing about which file they are.
GENERIC = {"mod.rs", "lib.rs", "main.rs"}

# Whether this run has re-keyed `CASES` as expected yet.
PROVEN = False


def moves(arguments: list[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """The `--rekey OLD=NEW` pairs among `arguments`, and the arguments left."""
    pairs, rest = [], []
    given = iter(arguments)
    for argument in given:
        if argument != "--rekey":
            rest.append(argument)
            continue
        value = next(given, "")
        old, _, new = value.partition("=")
        if not old or not new or "=" in new:
            raise SystemExit(f"--rekey takes OLD=NEW, not {value!r}")
        if ("/" in old) != ("/" in new):
            raise SystemExit(
                f"--rekey {value}: a file is re-keyed to a file, and a module path to a module path"
            )
        pairs.append((old, new))
    sources: dict[str, set[str]] = {}
    for old, new in pairs:
        sources.setdefault(new, set()).add(old)
    for new, olds in sorted(sources.items()):
        if len(olds) > 1:
            raise SystemExit(
                f"--rekey: {new} is named for {', '.join(sorted(olds))}; "
                "entries merged from several files are re-keyed by hand"
            )
    return pairs, rest


@dataclass
class Entry:
    """One `[[table]]` entry of a record, and where it sits.

    `tail` is the run of blank and comment lines at its end, which introduces
    the next entry rather than belonging to this one, so an entry split in two
    carries it once.
    """

    table: str
    start: int
    end: int
    body: str
    tail: str

    def value(self, name: str) -> str | None:
        """A one-line string or integer field's value, if the entry has one."""
        found = re.search(rf'^{name} = (?:"([^"]*)"|(\d+))[ \t]*$', self.body, re.M)
        if found is None:
            return None
        return found.group(1) if found.group(1) is not None else found.group(2)


def entries(text: str) -> list[Entry]:
    """Every entry of a record, in order."""
    heads = [(found.start(), found.group(1)) for found in HEADER.finditer(text)]
    found = []
    for (start, table), (end, _) in zip(heads, heads[1:] + [(len(text), "")]):
        lines = text[start:end].splitlines(keepends=True)
        cut = len(lines)
        while cut > 1 and (not lines[cut - 1].strip() or lines[cut - 1].startswith("#")):
            cut -= 1
        found.append(Entry(table, start, end, "".join(lines[:cut]), "".join(lines[cut:])))
    return found


def keyed(body: str, path: str, fields: tuple[str, ...], counts: tuple[int, ...]) -> str:
    """An entry's text keyed by `path` with `counts` for `fields`. A zero
    count is left out, as the records leave it out."""
    counted = re.compile(rf"^(?:{'|'.join(fields)}) = \d+[ \t]*\n", re.M)
    out = []
    for line in counted.sub("", body).splitlines(keepends=True):
        if re.match(r'^path = "[^"]*"[ \t]*$', line):
            out.append(f'path = "{path}"\n')
            out += [f"{name} = {count}\n" for name, count in zip(fields, counts) if count]
        else:
            out.append(line)
    return "".join(out)


def spelled(fields: tuple[str, ...], counts: tuple[int, ...]) -> str:
    return ", ".join(f"{name} {count}" for name, count in zip(fields, counts))


@dataclass
class Rekeying:
    """The rewrite of one record under the moves a run names."""

    text: str
    pairs: list[tuple[str, str]]
    replaced: list[tuple[Entry, str]] = field(default_factory=list)
    changes: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    used: set[str] = field(default_factory=set)
    split: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        global PROVEN
        if not PROVEN:
            failures = self_test()
            if failures:
                raise SystemExit(
                    "the re-keying gets cases it must get right:\n    " + "\n    ".join(failures)
                )
            PROVEN = True

    def files(
        self,
        group: list[Entry],
        fields: tuple[str, ...],
        census: dict[str, tuple[int, ...]],
        label: str,
    ) -> None:
        """Re-keys `group`, entries keyed by `path` that count `fields`,
        against `census`, the tree's count for each file."""
        zero = (0,) * len(fields)
        recorded = {
            entry.value("path"): tuple(int(entry.value(name) or 0) for name in fields)
            for entry in group
        }
        destinations: dict[str, list[str]] = {}
        for old, new in self.pairs:
            if "/" in old:
                destinations.setdefault(old, []).append(new)
        for entry in group:
            path = entry.value("path")
            if path not in destinations:
                continue
            self.used.add(path)
            was, now = recorded[path], census.get(path, zero)
            if now == was:
                continue
            left = tuple(w - n for w, n in zip(was, now))
            if min(left) < 0:
                self.problems.append(
                    f"{label}: {path} holds more than it did ({spelled(fields, was)} -> "
                    f"{spelled(fields, now)}); a new site is recorded, not re-keyed"
                )
                continue
            arrived = {}
            for new in destinations[path]:
                got = tuple(c - r for c, r in zip(census.get(new, zero), recorded.get(new, zero)))
                if new != path and any(got):
                    arrived[new] = got
            already = sorted(new for new in arrived if new in recorded)
            if already:
                self.problems.append(
                    f"{label}: {', '.join(already)} is recorded already; "
                    f"merge {path}'s entry into it by hand"
                )
                continue
            total = tuple(map(sum, zip(*arrived.values()))) if arrived else zero
            if total != left:
                gained = "; ".join(f"{new}: {spelled(fields, got)}" for new, got in arrived.items())
                self.problems.append(
                    f"{label}: {spelled(fields, left)} left {path}, "
                    f"but its destinations gained {gained or 'nothing'}"
                )
                continue
            pieces = ([(path, now)] if any(now) else []) + list(arrived.items())
            self.replaced.append(
                (entry, "\n".join(keyed(entry.body, p, fields, c) for p, c in pieces) + entry.tail)
            )
            self.changes.append(
                f"{label}: {path} ({spelled(fields, was)}) -> "
                + "; ".join(f"{p} ({spelled(fields, c)})" for p, c in pieces)
            )
            if len(pieces) > 1:
                self.split.append(
                    f"read the whys of {label}'s {len(pieces)} entries for "
                    f"{', '.join(p for p, _ in pieces)}: each carries the whole of {path}'s"
                )

    def items(self, group: list[Entry], label: str) -> None:
        """Re-keys `group`, entries keyed by the module path in `item`."""
        renames = sorted(
            ((old, new) for old, new in self.pairs if "/" not in old),
            key=lambda pair: -len(pair[0]),
        )
        for entry in group:
            item = entry.value("item") or ""
            for old, new in renames:
                if item == old or item.startswith(old + "::"):
                    self.used.add(old)
                    moved = new + item[len(old) :]
                    body = entry.body.replace(f'item = "{item}"', f'item = "{moved}"', 1)
                    self.replaced.append((entry, body + entry.tail))
                    self.changes.append(f"{label}: {item} -> {moved}")
                    break

    def result(self) -> str:
        """The rewritten record. Exits naming every problem when the moves do
        not account for the change."""
        if self.problems:
            raise SystemExit(
                "The moves named do not account for the change; nothing is written.\n"
                + "\n".join(f"    {problem}" for problem in self.problems)
            )
        text = self.text
        for entry, replacement in sorted(self.replaced, key=lambda done: -done[0].start):
            text = text[: entry.start] + replacement + text[entry.end :]
        return text

    def report(self, record: str, text: str) -> list[str]:
        """What a run that writes `text` tells its user: each change, each
        move that matched nothing in this record, and each `why` that names an
        old key."""
        lines = [f"re-keyed {change}" for change in self.changes]
        lines += [
            f"--rekey {old}: nothing in {record} is keyed by it"
            for old in dict.fromkeys(old for old, _ in self.pairs)
            if old not in self.used
        ]
        lines += self.split
        for old in dict.fromkeys(old for old, _ in self.pairs):
            names = {old}
            if "/" in old:
                names.add(old.split("/src/", 1)[-1])
                if old.rsplit("/", 1)[-1] not in GENERIC:
                    names.add(old.rsplit("/", 1)[-1])
            for found in WHY.finditer(text):
                why = (found.group(1) or found.group(2) or "").replace("\\\n", "")
                if any(name in why for name in names):
                    line = text.count("\n", 0, found.start()) + 1
                    lines.append(f"read the why at {record}:{line}: it names {old}")
        return lines


def rekeyed(text: str, pairs: list[tuple[str, str]], how) -> Rekeying:
    """Runs `how` over a fresh rewrite of `text` and returns it."""
    rekeying = Rekeying(text, pairs)
    how(rekeying, entries(text))
    return rekeying


# Each case: a record, the moves, the tree's census of each file, and what the
# record must become, or the start of the problem it must be refused with.
CASES = [
    (
        "a file renamed whole",
        """
        [[site]]
        path = "src/a/mod.rs"
        count = 3
        why = "The reason."
        """,
        [("src/a/mod.rs", "src/a.rs")],
        {"src/a.rs": (3,)},
        """
        [[site]]
        path = "src/a.rs"
        count = 3
        why = "The reason."
        """,
    ),
    (
        "a file split, part of it staying",
        """
        [[site]]
        path = "src/a.rs"
        count = 5
        why = \"\"\"\\
        The reason.\"\"\"

        # The next entry's comment.
        [[site]]
        path = "src/z.rs"
        count = 1
        why = "Another."
        """,
        [("src/a.rs", "src/a/b.rs"), ("src/a.rs", "src/a/c.rs")],
        {"src/a.rs": (2,), "src/a/b.rs": (2,), "src/a/c.rs": (1,), "src/z.rs": (1,)},
        """
        [[site]]
        path = "src/a.rs"
        count = 2
        why = \"\"\"\\
        The reason.\"\"\"

        [[site]]
        path = "src/a/b.rs"
        count = 2
        why = \"\"\"\\
        The reason.\"\"\"

        [[site]]
        path = "src/a/c.rs"
        count = 1
        why = \"\"\"\\
        The reason.\"\"\"

        # The next entry's comment.
        [[site]]
        path = "src/z.rs"
        count = 1
        why = "Another."
        """,
    ),
    (
        "a new site in the destination",
        """
        [[site]]
        path = "src/a.rs"
        count = 3
        why = "The reason."
        """,
        [("src/a.rs", "src/b.rs")],
        {"src/b.rs": (4,)},
        "site: count 3 left src/a.rs, but its destinations gained src/b.rs: count 4",
    ),
    (
        "a destination recorded already",
        """
        [[site]]
        path = "src/a.rs"
        count = 3
        why = "The reason."

        [[site]]
        path = "src/b.rs"
        count = 1
        why = "Another."
        """,
        [("src/a.rs", "src/b.rs")],
        {"src/b.rs": (4,)},
        "site: src/b.rs is recorded already",
    ),
    (
        "two counts, divided",
        """
        [[gate]]
        path = "src/a.rs"
        code = 1
        tests = 2
        """,
        [("src/a.rs", "src/a/tests.rs")],
        {"src/a.rs": (1, 0), "src/a/tests.rs": (0, 2)},
        """
        [[gate]]
        path = "src/a.rs"
        code = 1

        [[gate]]
        path = "src/a/tests.rs"
        tests = 2
        """,
    ),
    (
        "items under a module path",
        """
        [[reach]]
        item = "spec::overlay_work_dir"
        tests = 1

        [[reach]]
        item = "spec::overlay_work_dir::Inner"
        code = 1

        [[reach]]
        item = "spec::overlay_work_dirs"
        code = 1
        """,
        [("spec::overlay_work_dir", "spec::overlay::overlay_work_dir")],
        {},
        """
        [[reach]]
        item = "spec::overlay::overlay_work_dir"
        tests = 1

        [[reach]]
        item = "spec::overlay::overlay_work_dir::Inner"
        code = 1

        [[reach]]
        item = "spec::overlay_work_dirs"
        code = 1
        """,
    ),
]


def self_test() -> list[str]:
    """Every case the re-keying gets wrong, described."""
    global PROVEN
    PROVEN = True
    failures = []
    for name, record, pairs, census, expected in CASES:
        text = textwrap.dedent(record).lstrip("\n")
        width = max(len(counts) for counts in census.values()) if census else 1
        fields = ("count",) if width == 1 else ("code", "tests")

        def how(rekeying: Rekeying, found: list[Entry]) -> None:
            files = [entry for entry in found if entry.table in ("site", "gate")]
            rekeying.files(files, fields, census, files[0].table if files else "")
            rekeying.items([entry for entry in found if entry.table == "reach"], "reach")

        try:
            got = rekeyed(text, pairs, how).result()
        except SystemExit as refusal:
            got = str(refusal).split("\n", 1)[-1].strip()
            if not got.startswith(expected):
                failures.append(f"{name}: refused with {got!r}")
            continue
        if got != textwrap.dedent(expected).lstrip("\n"):
            failures.append(f"{name}: read\n{got}")
    PROVEN = False
    return failures


if __name__ == "__main__":
    import sys

    problems = self_test()
    for problem in problems:
        print(problem, file=sys.stderr)
    if not problems:
        print(f"{len(CASES)} moves re-keyed as expected.")
    sys.exit(1 if problems else 0)
