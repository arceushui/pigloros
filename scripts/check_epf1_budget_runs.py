#!/usr/bin/env python3
"""Judge the CI records of the EPF1 budget workloads.

Usage: check_epf1_budget_runs.py <records> --baseline <file> --proposed <file>

It fails on a failed or missing run, on values of rows 3 to 6 that must be equal
and differ, and on a value more than ``RISE_PERCENT`` above the checked-in
baseline. Without a baseline file it says that no rise was checked. It chooses no
ceiling: the official runs are on the release VMs.

``--proposed`` gets the values of a set that passes apart from rises, in the
baseline's format, for review.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import epf1_budget_tool as tool

RUNS = 2
# A ceiling is twice a measured value or the value itself, so a rise is named well before that.
RISE_PERCENT = 25
COMPARED = (*tool.MEASURED, "largest_timeline_events")
BASELINE_FORMAT = 1


def run_problems(records: list[dict]) -> list[str]:
    """Why the runs themselves do not pass."""
    if not records:
        return ["there are no records"]
    missing = sorted(set(tool.ROWS) - {record["row"] for record in records})
    problems = [f"row {row} has no record" for row in missing]
    return problems + tool.set_problems(records, RUNS)


def highest(records: list[dict]) -> dict:
    """The highest of each compared value over the runs of each row."""
    return {
        str(row): {
            name: max(r["values"][name] for r in records if r["row"] == row) for name in COMPARED
        }
        for row in tool.ROWS
    }


def baseline_rows(path: Path) -> dict:
    """The rows of a baseline file, which holds every compared value of every row."""
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("format") != BASELINE_FORMAT:
        raise ValueError(f"{path} is not a baseline of format {BASELINE_FORMAT}")
    for row in tool.ROWS:
        values = document["rows"].get(str(row), {})
        unread = [name for name in COMPARED if not isinstance(values.get(name), int)]
        if unread:
            raise ValueError(f"{path} lacks {', '.join(unread)} of row {row}")
    return document["rows"]


def rises(found: dict, baseline: dict) -> list[str]:
    return [
        f"row {row} {name} rose from {baseline[row][name]} to {value},"
        f" more than {RISE_PERCENT} percent"
        for row, values in found.items()
        for name, value in values.items()
        if value * 100 > baseline[row][name] * (100 + RISE_PERCENT)
    ]


def table(found: dict, baseline: dict | None) -> str:
    lines = ["| Row | Value | Highest | Baseline |", "| --- | --- | --- | --- |"]
    for row, values in found.items():
        for name, value in values.items():
            before = baseline[row][name] if baseline else "none"
            lines.append(f"| {row} | {name} | {value} | {before} |")
    return "\n".join(lines) + "\n"


def judge(records_directory: Path, baseline: Path, proposed: Path) -> tuple[list[str], str]:
    """The problems of a set of records, and the report of the run."""
    records = [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(records_directory.glob("*.json"))
    ]
    problems = run_problems(records)
    if problems:
        return problems, "The runs did not pass, so no value was compared.\n"
    found = highest(records)
    source = f"commit {os.environ.get('GITHUB_SHA')}, run {os.environ.get('GITHUB_RUN_ID')}"
    proposal = {"format": BASELINE_FORMAT, "source": source, "rows": found}
    proposed.write_text(json.dumps(proposal, indent=2) + "\n", encoding="utf-8")
    if not baseline.exists():
        report = f"No baseline is checked in at {baseline}: rises were NOT checked.\n"
        print(f"::warning::{report.strip()}")
        return [], report + table(found, None)
    before = baseline_rows(baseline)
    return rises(found, before), table(found, before)


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("records", type=Path)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--proposed", type=Path, required=True)
    options = parser.parse_args(arguments)
    try:
        problems, report = judge(options.records, options.baseline, options.proposed)
    except (OSError, KeyError, TypeError, AttributeError, ValueError) as error:
        problems, report = [f"a record or the baseline can't be read: {error!r}"], ""
    report += "".join(f"- {problem}\n" for problem in problems)
    print(report, end="")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as stream:
            stream.write(report)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
