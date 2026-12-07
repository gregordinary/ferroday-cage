#!/usr/bin/env python3
"""Check the recorded census of idioms the workspace answers once.

Some concepts have one answer in this workspace and are meant to keep having
one: how a path is split into components, how a deadline is computed, how a
local path becomes a `file://` URL. A second implementation of one of those is
not a compile error and not something a reviewer reliably spots -- the copies
drift apart later, at the point where the two disagree.

`tools/idioms.toml` records where each idiom appears and how many times. This
compares the record against the tree and fails on any difference. It is not a
ban: a new site is sometimes right, and then it is recorded with the reason it
is a second answer. What the check buys is that the decision is *made*, in a
diff a reviewer can see, rather than arrived at by nobody.

This watches the shapes `clippy.toml` cannot: an operator, a hand-written
split, a formatted string. A concept clippy can express as a disallowed method
belongs there instead, so that each has exactly one guard.

The crates' `src` trees and their examples are scanned. An example is
documentation a reader copies from, so a second answer there transfers into a
consumer's code exactly as one in `src` would, and it is the tree a reviewer is
least likely to read twice. Integration tests are not scanned: a test's numbers
and paths are its own literals rather than a caller's, so the shapes these
idioms name are usually not the hazard they name, and the test conventions
belong to `CONTRIBUTING.md`. Within a file only code counts: every test-only
item and every comment are cut first, and a module file only a test build reads
is cut whole, so a test constructing the shape under test and a comment naming
it are not sites. `tools/rust_source.py` is that
reading, shared with `tools/check-seam.py`.

Usage:

    python3 tools/check-idioms.py [--rekey OLD=NEW]...

Exits non-zero, naming every difference, when the tree and the record disagree.

A move changes the file a site is recorded under while the site stays what it
was. `--rekey OLD=NEW` re-keys the record to follow it, and writes the record
only when the check then passes. `tools/rekey.py` says what it checks.
"""

from __future__ import annotations

import functools
import re
import sys
import tomllib
from pathlib import Path

# The shared reader sits beside this script, which names its own directory
# rather than relying on the interpreter to, since `python3 -I` does not. A run
# leaves no bytecode behind it.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rekey import Entry, Rekeying, moves, rekeyed  # noqa: E402
from rust_source import code  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
INVENTORY = REPO / "tools" / "idioms.toml"


TREES = ("src", "examples")


def sources() -> list[Path]:
    """Every Rust file the crates build, in path order."""
    return sorted(
        path
        for tree in TREES
        for path in REPO.glob(f"crates/*/{tree}/**/*.rs")
    )


@functools.cache
def census(pattern: str) -> dict[str, int]:
    """Where `pattern` occurs in the crates' code, and how often."""
    found = {}
    for path in sources():
        occurrences = len(re.findall(pattern, code(path)))
        if occurrences:
            found[str(path.relative_to(REPO))] = occurrences
    return found


def differences(recorded: dict[str, int], found: dict[str, int]) -> list[str]:
    """How the tree differs from the record, one line each."""
    lines = []
    for path in sorted(set(recorded) | set(found)):
        was, now = recorded.get(path, 0), found.get(path, 0)
        if was == now:
            continue
        if not was:
            lines.append(f"    new      {path}: {now}")
        elif not now:
            lines.append(f"    gone     {path}: was {was}")
        else:
            lines.append(f"    changed  {path}: {was} -> {now}")
    return lines


def rekey_sites(rekeying: Rekeying, found: list[Entry]) -> None:
    """Re-keys each idiom's sites against that idiom's own census."""
    groups: list[list[Entry]] = []
    for entry in found:
        if entry.table == "idiom":
            groups.append([])
        elif entry.table == "idiom.site":
            groups[-1].append(entry)
    for idiom, sites in zip(tomllib.loads(rekeying.text)["idiom"], groups, strict=True):
        found_now = {path: (count,) for path, count in census(idiom["pattern"]).items()}
        rekeying.files(sites, ("count",), found_now, f"idiom {idiom['name']!r}")


def main() -> int:
    pairs, rest = moves(sys.argv[1:])
    if rest:
        print(__doc__, file=sys.stderr)
        return 2
    text = INVENTORY.read_text(encoding="utf-8")
    rekeying = rekeyed(text, pairs, rekey_sites) if pairs else None
    if rekeying:
        text = rekeying.result()
    inventory = tomllib.loads(text)
    failures, sites = [], 0

    for idiom in inventory["idiom"]:
        recorded = {site["path"]: site["count"] for site in idiom.get("site", [])}
        sites += sum(recorded.values())
        missing = [path for path in recorded if not (REPO / path).exists()]
        changes = differences(recorded, census(idiom["pattern"]))
        if missing:
            changes = [f"    absent   {path}" for path in sorted(missing)] + changes
        if changes:
            failures.append(
                "\n".join(
                    [f"{idiom['name']}: the record and the tree disagree."]
                    + changes
                    + [f"    The answer: {idiom['answer']}"]
                )
            )

    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        print(
            "\nReach for the answer, or record the site in tools/idioms.toml "
            "with the reason it is a second one. Where code moved, --rekey "
            "OLD=NEW re-keys the record to follow it.",
            file=sys.stderr,
        )
        if rekeying:
            print("tools/idioms.toml is left as it was.", file=sys.stderr)
        return 1
    if rekeying:
        INVENTORY.write_text(text, encoding="utf-8")
        for line in rekeying.report("tools/idioms.toml", text):
            print(line)
    print(f"{len(inventory['idiom'])} idioms, {sites} recorded sites: unchanged.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
