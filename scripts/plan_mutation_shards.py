#!/usr/bin/env python3
"""Size the mutation shard matrix from the mutants the diff selects.

`plan` publishes the mutant total, the shard count and the matrix. `verify` lets
a shard confirm, with the same listing command, that it divides the planned set.
Anything this script does not recognise is an error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

MUTANTS_PER_SHARD = 10
MAX_SHARDS = 16
# cargo-mutants 27.1.0 exits 0 with an empty stdout and one of these lines on
# stderr when a diff selects nothing.
NO_MUTANT_MESSAGES = (
    "Diff file is empty",
    "Diff changes no Rust source files",
    "No mutants to filter",
)
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


class PlanError(Exception):
    """The listing cannot be trusted."""


def selection_arguments(diff: str) -> list[str]:
    """Return the arguments that decide which mutants the shards divide."""
    return [
        "--workspace",
        "--all-features",
        "--in-diff",
        diff,
        "--no-shuffle",
        "--cargo-arg=--locked",
    ]


def shard_count(total: int) -> int:
    return min(MAX_SHARDS, (total + MUTANTS_PER_SHARD - 1) // MUTANTS_PER_SHARD)


def count_mutants(status: int, stdout: str, stderr: str) -> int:
    if status != 0:
        raise PlanError(f"cargo mutants --list exited with status {status}")
    lines = [ANSI_ESCAPE.sub("", line).strip() for line in stderr.splitlines()]
    if not stdout.strip():
        known = [f"INFO {message}" for message in NO_MUTANT_MESSAGES]
        if sum(line in known for line in lines) != 1 or any(
            line.startswith(("WARN", "ERROR")) for line in lines
        ):
            raise PlanError("empty listing without exactly one known no-mutant message")
        return 0
    try:
        mutants = json.loads(stdout)
    except ValueError as error:
        raise PlanError(f"listing is not JSON: {error}") from error
    if (
        not isinstance(mutants, list)
        or not mutants
        or not all(
            isinstance(mutant, dict)
            and isinstance(mutant.get("name"), str)
            and mutant["name"]
            for mutant in mutants
        )
    ):
        raise PlanError("listing is not a non-empty array of named mutants")
    return len(mutants)


def list_mutants(diff: str) -> int:
    result = subprocess.run(
        ["cargo", "mutants", "--list", "--json", *selection_arguments(diff)],
        capture_output=True,
        text=True,
        check=False,
    )
    sys.stderr.write(result.stderr)
    return count_mutants(result.returncode, result.stdout, result.stderr)


def plan(diff: str) -> None:
    output = os.environ["GITHUB_OUTPUT"]
    total = list_mutants(diff)
    shards = shard_count(total)
    matrix = json.dumps(list(range(shards)), separators=(",", ":"))
    with open(output, "a", encoding="utf-8") as handle:
        handle.write(f"total={total}\nshards={shards}\nmatrix={matrix}\n")
    print(f"{total} mutants in {shards} shards")


def verify(diff: str, total: int, shards: int, shard: int) -> None:
    found = list_mutants(diff)
    if found != total:
        raise PlanError(f"this shard lists {found} mutants, the plan has {total}")
    if shards != shard_count(found):
        raise PlanError(f"{found} mutants need {shard_count(found)} shards, not {shards}")
    if not 0 <= shard < shards:
        raise PlanError(f"shard {shard} is outside a plan of {shards} shards")
    print(f"shard {shard} of {shards} divides the planned {total} mutants")


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "verify"):
        command = commands.add_parser(name)
        command.add_argument("--diff", required=True)
        if name == "verify":
            for option in ("--total", "--shards", "--shard"):
                command.add_argument(option, type=int, required=True)
    options = parser.parse_args(arguments)
    try:
        if options.command == "plan":
            plan(options.diff)
        else:
            verify(options.diff, options.total, options.shards, options.shard)
    except PlanError as error:
        print(f"mutation shard plan rejected: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
