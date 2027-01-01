#!/usr/bin/env python3
"""Split the mutants the diff selects into shards of single-package runs.

A shard's unmutated baseline tests every package it mutates under one per-test
timeout, so each cargo-mutants run takes a slice of exactly one package. A slice
takes every nth mutant, so that a file whose mutants are all slow to test is
spread over the package's slices. A shard may hold runs of several packages. `plan` publishes the mutant total and digest,
the shard count and the matrix. `verify` lets a shard confirm, with the same
listing command, that it cuts the planned mutants, and writes its package
slices. Anything this script does not recognise is an error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

# Loads are counted in mutants. A run spends about 260 s on its build and
# baseline before its first mutant and a caught mutant takes 25 to 64 s, so a
# run weighs six mutants. A Gateway mutant builds and runs its suite in about
# 150 s, so it counts as four.
RUN_WEIGHT = 6
PACKAGE_WEIGHTS = {"piglor-gateway": 4}
# The planner does not cut a slice of this many mutants or fewer.
MUTANTS_PER_SLICE = 10
MAX_SHARDS = 24
PACKAGE_NAME = re.compile(r"[A-Za-z0-9_-]+")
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


def selection_arguments(diff: str, package: str | None = None) -> list[str]:
    """Return the arguments that decide which mutants a slice is cut from."""
    scope = ["--workspace"] if package is None else ["--package", package]
    return [
        *scope,
        "--all-features",
        "--in-diff",
        diff,
        "--no-shuffle",
        "--cargo-arg=--locked",
    ]


def spread(
    units: list[tuple[int, str, int, int]], shards: int,
) -> tuple[int, list[list[tuple[str, int, int]]]]:
    """Give each run, heaviest first, to the lightest of `shards` shards.

    Return the largest load and each shard's (package, slice, slices) runs.
    """
    loads = [0] * shards
    plan: list[list[tuple[str, int, int]]] = [[] for _ in range(shards)]
    for weight, package, index, of in sorted(
        units, key=lambda unit: (-unit[0], unit[1], unit[2]),
    ):
        lightest = loads.index(min(loads))
        plan[lightest].append((package, index, of))
        loads[lightest] += weight
    return max(loads), plan


def pack_shards(mutants: list[tuple[str, str]]) -> list[list[tuple[str, int, int]]]:
    """Give each shard its (package, slice, slices) runs.

    Start with one slice per package and cut the package with the heaviest
    slice once more, until that slice has ten mutants or fewer, keeping the cut
    whose largest shard is lightest. Then use the fewest shards that keep that
    load, or the load of a ten-mutant run if that is more.
    """
    counts: dict[str, int] = {}
    for package, _ in mutants:
        counts[package] = counts.get(package, 0) + 1
    if not counts:
        return []
    slices = dict.fromkeys(counts, 1)

    def size(package: str, index: int = 0) -> int:
        """Mutants in one slice, the largest by default, as round-robin cuts it."""
        return len(range(index, counts[package], slices[package]))

    def weight(package: str, index: int = 0) -> int:
        """What that slice's mutants weigh."""
        return size(package, index) * PACKAGE_WEIGHTS.get(package, 1)

    best_load, best_units = None, []
    while True:
        units = [
            (
                RUN_WEIGHT + weight(package, index),
                package, index, slices[package],
            )
            for package in counts
            for index in range(slices[package])
        ]
        load = spread(units, MAX_SHARDS)[0]
        if best_load is None or load < best_load:
            best_load, best_units = load, units
        largest = max(counts, key=weight)
        # More slices only add weight, so none can beat an even split of it.
        if (
            size(largest) <= MUTANTS_PER_SLICE
            or sum(unit[0] for unit in units) >= best_load * MAX_SHARDS
        ):
            break
        # The fewest slices that make its largest one smaller, none empty.
        smaller = size(largest) - 1
        slices[largest] = (counts[largest] + smaller - 1) // smaller
    limit = max(best_load, RUN_WEIGHT + MUTANTS_PER_SLICE)
    return next(
        plan
        for load, plan in (
            spread(best_units, shards) for shards in range(1, MAX_SHARDS + 1)
        )
        if load <= limit
    )


def parse_listing(status: int, stdout: str, stderr: str) -> list[tuple[str, str]]:
    """Return (package, name) of each listed mutant, in listing order."""
    if status != 0:
        raise PlanError(f"cargo mutants --list exited with status {status}")
    lines = [ANSI_ESCAPE.sub("", line).strip() for line in stderr.splitlines()]
    if not stdout.strip():
        known = [f"INFO {message}" for message in NO_MUTANT_MESSAGES]
        if sum(line in known for line in lines) != 1 or any(
            line.startswith(("WARN", "ERROR")) for line in lines
        ):
            raise PlanError("empty listing without exactly one known no-mutant message")
        return []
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
            and isinstance(mutant.get("package"), str)
            and PACKAGE_NAME.fullmatch(mutant["package"])
            for mutant in mutants
        )
    ):
        raise PlanError("listing is not a non-empty array of named mutants of packages")
    return [(mutant["package"], mutant["name"]) for mutant in mutants]


def digest_of(mutants: list[tuple[str, str]]) -> str:
    """Identify the mutants in listing order, which is what slices are cut from."""
    return hashlib.sha256(json.dumps(mutants).encode("utf-8")).hexdigest()


def list_mutants(diff: str, package: str | None = None) -> list[tuple[str, str]]:
    result = subprocess.run(
        ["cargo", "mutants", "--list", "--json", *selection_arguments(diff, package)],
        capture_output=True,
        text=True,
        check=False,
    )
    sys.stderr.write(result.stderr)
    return parse_listing(result.returncode, result.stdout, result.stderr)


def plan(diff: str) -> None:
    output = os.environ["GITHUB_OUTPUT"]
    mutants = list_mutants(diff)
    shards = pack_shards(mutants)
    matrix = json.dumps(list(range(len(shards))), separators=(",", ":"))
    with open(output, "a", encoding="utf-8") as handle:
        handle.write(
            f"total={len(mutants)}\ndigest={digest_of(mutants)}\n"
            f"shards={len(shards)}\nmatrix={matrix}\n"
        )
    print(f"{len(mutants)} mutants in {len(shards)} shards")
    for index, runs in enumerate(shards):
        print(f"shard {index}: " + ", ".join(f"{p} {s}/{n}" for p, s, n in runs))


def verify(
    diff: str, total: int, digest: str, shards: int, shard: int, assignments: str,
) -> None:
    mutants = list_mutants(diff)
    if len(mutants) != total:
        raise PlanError(f"this shard lists {len(mutants)} mutants, the plan has {total}")
    if digest_of(mutants) != digest:
        raise PlanError("this shard lists different mutants, or another order, than the plan")
    planned = pack_shards(mutants)
    if shards != len(planned):
        raise PlanError(f"these mutants need {len(planned)} shards, not {shards}")
    if not 0 <= shard < shards:
        raise PlanError(f"shard {shard} is outside a plan of {shards} shards")
    # A slice is cut from the package's own listing, so that listing must be
    # exactly the package's part of the planned one.
    for package in sorted({run[0] for run in planned[shard]}):
        if list_mutants(diff, package) != [m for m in mutants if m[0] == package]:
            raise PlanError(f"{package} alone lists other mutants than the plan")
    with open(assignments, "w", encoding="utf-8") as handle:
        for package, index, of in planned[shard]:
            handle.write(f"{package} {index} {of}\n")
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
            command.add_argument("--digest", required=True)
            command.add_argument("--assignments", required=True)
    options = parser.parse_args(arguments)
    try:
        if options.command == "plan":
            plan(options.diff)
        else:
            verify(
                options.diff, options.total, options.digest, options.shards,
                options.shard, options.assignments,
            )
    except PlanError as error:
        print(f"mutation shard plan rejected: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
