#!/usr/bin/env python3
"""Check that every public builder setting is spelled on the command line.

`fcage` is a consumer of the library and nothing else, and its help, its README,
and the guide say what it covers. The CLI's own tests cannot check that claim:
they read the `FLAGS` table, and a library method absent from the table is
absent from both sides of the comparison. Only a record naming both surfaces
can catch a builder that grew a setting `fcage` never learned.

`tools/parity.toml` is that record -- every setting the committed public API
snapshot holds for each builder, against the flag or flags that reach it, or the
reason it has none. This compares the record against the snapshot and against
the CLI's flag table, and fails on any difference.

A builder is found rather than listed. A setting is an inherent method that
takes the type by value and returns it, which is the shape every configurable
type in the crate gives its settings, and any public type with one is a builder
the record must name. A constructor, a terminal and an accessor have other
shapes and are not settings. A setting taken by reference (`&mut self`
returning `&mut Self`) would slip past that reading, so one fails the check
outright: the crate's builders take themselves by value.

A flag is checked for the invocations that take it as well as for existing.
The flag table records each flag's modes, and a flag a launch refuses -- a
removal's, an export's, `--help` -- cannot be what reaches a launch builder's
setting. A builder of another mode names that mode in the record.

Most entries of the table name the option they fill through one of a few
macros, `take: Take::One(path!(rootfs))`, and those are read for that too. The
option is named after the flag or after a setting recorded against it, and no
invocation takes two flags that fill one option the same way, so an entry copied
from its neighbour and left filling its neighbour's option fails here. An entry
that writes its take out is not read, and neither is what a launch does with an
option once it is filled.

It is not a demand that everything have a flag. Some settings genuinely cannot,
for one of three reasons: the setting takes executable behavior an argument
cannot carry, it is spelled somewhere other than a flag, or it belongs to a
capability the tool does not offer. `tools/parity.toml` records which reason
applies to each, and the run prints how many there are; a count stated here as
well would be a third copy of a number that moves.

Usage:

    python3 tools/check-parity.py

Exits non-zero, naming every difference, when the record and the two surfaces
disagree.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path
from typing import NamedTuple

REPO = Path(__file__).resolve().parent.parent
RECORD = REPO / "tools" / "parity.toml"
SNAPSHOT = REPO / "crates" / "ferroday-cage" / "public-api.txt"
CLI = REPO / "crates" / "ferroday-cage-cli" / "src"

# The CLI's flag table, from its definition to its closing bracket, at any
# visibility.
TABLE = re.compile(
    r"^(?:pub(?:\([^)]*\))? )?const FLAGS: &\[Flag\] = &\[\n(.*?)^\];", re.MULTILINE | re.DOTALL
)

KINDS = {"code", "positional", "library"}

# An inherent impl block's header: `impl Type`, `impl<'a> Type<'a>`. A trait
# impl names the trait first and is not matched.
IMPL = re.compile(r"^impl(?:<[^>]*>)? (ferroday_cage::[A-Za-z0-9_:]+)(?:<[^>]*>)?$")

# A method line inside one: its path, its name, and where its parameters open.
METHOD = re.compile(
    r"^pub (?:const )?(?:unsafe )?fn (ferroday_cage::[A-Za-z0-9_:]+)(?:<[^>]*>)?"
    r"::([A-Za-z_][A-Za-z0-9_]*)(?:<.*?>)?\("
)


def signature(line: str, opening: int) -> tuple[str, str]:
    """A method line's parameter list and its return type.

    The parameters are read by matching the parenthesis that opens them, since
    a closure bound such as `impl FnMut(&Entry) -> bool` carries an arrow of its
    own. A `where` clause after the return type is dropped.
    """
    depth = 0
    for at in range(opening, len(line)):
        if line[at] == "(":
            depth += 1
        elif line[at] == ")":
            depth -= 1
            if depth == 0:
                parameters = line[opening + 1 : at]
                rest = line[at + 1 :]
                returned = rest[4:] if rest.startswith(" -> ") else ""
                return parameters, returned.split(" where ")[0]
    return line[opening + 1 :], ""


def returns_itself(returned: str, path: str) -> bool:
    """Whether `returned` names the type at `path` itself."""
    return returned == "Self" or re.fullmatch(re.escape(path) + r"(?:<[^>]*>)?", returned) is not None


def types() -> set[str]:
    """Every type the snapshot has an inherent impl block for."""
    return {
        match.group(1)
        for line in SNAPSHOT.read_text(encoding="utf-8").splitlines()
        if (match := IMPL.match(line))
    }


def methods() -> list[tuple[str, str, str, str]]:
    """Every inherent method in the snapshot: its type, name, parameters, return."""
    found = []
    own = None
    for line in SNAPSHOT.read_text(encoding="utf-8").splitlines():
        if line.startswith("impl"):
            match = IMPL.match(line)
            own = match.group(1) if match else None
            continue
        if own is None:
            continue
        match = METHOD.match(line)
        if not match or match.group(1) != own:
            continue
        parameters, returned = signature(line, match.end() - 1)
        found.append((own, match.group(2), parameters, returned))
    return found


def builders() -> dict[str, list[str]]:
    """Every builder in the snapshot and its settings, in order of appearance.

    Rustdoc lists a method once per impl block, and a generic builder's blocks
    repeat it; each setting is kept once.
    """
    found: dict[str, list[str]] = {}
    for path, name, parameters, returned in methods():
        by_value = re.match(r"(?:mut )?self(?:,|$)", parameters) is not None
        if by_value and returns_itself(returned, path):
            settings = found.setdefault(path, [])
            if name not in settings:
                settings.append(name)
    return found


def by_reference() -> list[str]:
    """Every setting written to take its builder by reference."""
    return [
        f"{path}::{name}"
        for path, name, parameters, returned in methods()
        if re.match(r"&(?:'\w+ )?mut self(?:,|$)", parameters)
        and returned.startswith("&")
        and returns_itself(re.sub(r"^&(?:'\w+ )?mut ", "", returned), path)
    ]


def flag_table() -> tuple[Path, str]:
    """The file under the CLI's `src` that defines `FLAGS`, and the table's
    entries.

    The table is found by its definition rather than by the file it sits in, so
    moving it to another of the CLI's modules, or widening it for a sibling to
    read, is not a change here. Exactly one definition is expected: with two,
    the check would be reading one of two answers.
    """
    found = [
        (path, table.group(1))
        for path in sorted(CLI.rglob("*.rs"))
        for table in TABLE.finditer(path.read_text(encoding="utf-8"))
    ]
    if not found:
        raise SystemExit(f"{CLI}: no FLAGS table")
    if len(found) > 1:
        raise SystemExit(f"{CLI}: a FLAGS table in each of {', '.join(str(path) for path, _ in found)}")
    return found[0]


class Flag(NamedTuple):
    """What the CLI's table says of one flag."""

    # The invocations that take it.
    modes: set[str]
    # The macro its take is written with, and the option that fills, dotted
    # where it sits in a group. Both are empty where the take is written out.
    macro: str
    fills: str


def flags() -> dict[str, Flag]:
    """Every long flag the CLI's own table declares, with the invocations that
    take it: `Launch` where a launch applies it, and each other mode it names.

    An entry states its `modes` and its `take` only where they differ from the
    table's defaults, which are a launch and a refusal: a launch takes a flag
    only when its entry gives it a `take` other than `Refused`. An entry whose
    `modes` is empty is taken by no invocation: the parse answers `--help` and
    `--version` before any mode's flags are read.
    """
    path, table = flag_table()
    found = {}
    for entry in re.split(r"^    Flag \{\n", table, flags=re.MULTILINE)[1:]:
        long = re.search(r'^        long: "(--[a-z0-9-]+)"', entry, re.MULTILINE)
        modes = re.search(r"^        modes: &\[([^\]]*)\],", entry, re.MULTILINE)
        take = re.search(
            r"^        take: Take::(\w+)(?:\(\s*(\w+)!\(\s*([\w.]+))?", entry, re.MULTILINE
        )
        if not long:
            raise SystemExit(f"{path}: a FLAGS entry names no flag")
        named = re.findall(r"Mode::(\w+)", modes.group(1)) if modes else ["Launch"]
        if modes and not named and modes.group(1).strip():
            raise SystemExit(f"{path}: {long.group(1)} names no mode this reads")
        refused = take is None or take.group(1) == "Refused"
        found[long.group(1)] = Flag(
            modes={mode for mode in named if mode != "Launch" or not refused},
            macro=(take and take.group(2)) or "",
            fills=(take and take.group(3)) or "",
        )
    if not any(flag.fills for flag in found.values()):
        raise SystemExit(f"{path}: no FLAGS entry names the option it fills")
    return found


def singular(name: str) -> str:
    """An option's name for one of what it collects: `repositories`, `ports`."""
    return re.sub(r"s$", "", re.sub(r"ies$", "y", name))


def misnamed(flag: str, fills: str, settings: list[str]) -> bool:
    """Whether the option at `fills` is named after neither `flag`, with or
    without its `no-`, nor any of the `settings` recorded against it.

    An option in a group may leave out of its own name what the group says, and
    one outside a group may say it ahead of a setting's name.
    """
    spelled = flag.removeprefix("--").replace("-", "_")
    after = {singular(name) for name in (spelled, re.sub(r"(^|_)no_", r"\1", spelled), *settings)}
    whole, own = singular(fills.replace(".", "_")), singular(fills.split(".")[-1])
    return not any(own == name or whole == name or whole.endswith(f"_{name}") for name in after)


def misfilled(record: dict, offered: dict[str, Flag]) -> list[str]:
    """Every flag whose entry fills an option that is not its own."""
    settings: dict[str, list[str]] = {}
    for builder in record["builder"]:
        for setting in builder.get("setting", []):
            for flag in setting.get("flags", []):
                settings.setdefault(flag, []).append(setting["name"])
    problems = []
    filled: dict[tuple[str, str], list[str]] = {}
    for name, flag in offered.items():
        if not flag.fills:
            continue
        if name in settings and misnamed(name, flag.fills, settings[name]):
            problems.append(f"    misnamed    {name}: it fills {flag.fills}")
        beside = filled.setdefault((flag.macro, flag.fills), [])
        for other in beside:
            if flag.modes & offered[other].modes:
                problems.append(f"    filled twice  {name}: it fills {flag.fills}, as {other} does")
        beside.append(name)
    return problems


def check(builder: dict, present: list[str], offered: dict[str, Flag]) -> list[str]:
    """How the record for one builder differs from the two surfaces."""
    recorded = {setting["name"]: setting for setting in builder.get("setting", [])}
    problems = []

    for name in present:
        if name not in recorded:
            problems.append(
                f"    unrecorded  {name}: give it a flag, or record why it has none"
            )
    for name in recorded:
        if name not in present:
            problems.append(f"    gone        {name}: the builder no longer offers it")

    for name, setting in recorded.items():
        named = setting.get("flags", [])
        kind = setting.get("kind")
        if named and kind:
            problems.append(f"    both        {name}: a setting has flags or a kind")
        elif not named and not kind:
            problems.append(f"    unspelled   {name}: name its flags, or its kind")
        elif kind and kind not in KINDS:
            problems.append(f"    kind        {name}: {kind!r} is not one of {sorted(KINDS)}")
        if kind and not setting.get("why"):
            problems.append(f"    unexplained {name}: a setting with no flag says why")
        for flag in named:
            if flag not in offered:
                problems.append(f"    missing     {name}: the CLI has no {flag}")
            elif not offered[flag].modes & {"Launch", builder.get("mode", "Launch")}:
                problems.append(
                    f"    elsewhere   {name}: {flag} is not taken by "
                    f"{'a launch' if 'mode' not in builder else 'a launch or ' + builder['mode']}"
                )
    return problems


def main() -> int:
    record = tomllib.loads(RECORD.read_text(encoding="utf-8"))
    offered = flags()
    found = builders()
    failures, total, unflagged = [], 0, 0

    recorded = {builder["path"] for builder in record["builder"]}
    unrecorded = sorted(set(found) - recorded)
    vanished = sorted(recorded - types())
    if vanished:
        failures.append(
            "\n".join(
                ["The record names builders the snapshot no longer holds."]
                + [f"    gone        {path}" for path in vanished]
            )
        )
    if unrecorded:
        failures.append(
            "\n".join(
                ["The snapshot holds builders the record does not name."]
                + [f"    unrecorded  {path}: {', '.join(found[path])}" for path in unrecorded]
            )
        )
    by_ref = by_reference()
    if by_ref:
        failures.append(
            "\n".join(
                ["A setting takes its builder by reference, which this check cannot see."]
                + [f"    by reference  {name}: take self by value" for name in by_ref]
            )
        )

    misplaced = misfilled(record, offered)
    if misplaced:
        failures.append(
            "\n".join(["The CLI's flag table fills an option from another's flag."] + misplaced)
        )

    for builder in record["builder"]:
        total += len(builder.get("setting", []))
        unflagged += sum(1 for s in builder.get("setting", []) if "kind" in s)
        problems = check(builder, found.get(builder["path"], []), offered)
        if problems:
            failures.append(
                "\n".join(
                    [f"{builder['name']}: the record and the surfaces disagree."]
                    + problems
                )
            )

    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        print(
            "\nAdd the flag, or record the setting in tools/parity.toml with why it "
            "has none. Regenerate crates/ferroday-cage/public-api.txt first if the "
            "public API moved.",
            file=sys.stderr,
        )
        return 1

    print(
        f"{len(record['builder'])} builders, {total} recorded settings "
        f"({unflagged} of them deliberately without a flag): unchanged. "
        f"{sum(1 for flag in offered.values() if flag.fills)} of {len(offered)} flags "
        "name the option they fill."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
