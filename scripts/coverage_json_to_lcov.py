#!/usr/bin/env python3
"""Write the LCOV line report for cargo-crap from the measured coverage JSON.

`cargo llvm-cov report --lcov` repeats the whole llvm-cov export, which takes
minutes, although the JSON export of the same run already holds every line
count. This derives the SF, DA, LF, LH and end_of_record records from that JSON
with the rules of LLVM's LineCoverageStats. No consumer reads the function or
branch records, so none is written. Anything unexpected is refused.
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import pathlib
import sys
import tempfile


EXPORT_TYPE = "llvm.coverage.json.export"
EXPORT_VERSION = "3.1.0"
# line, column, count, has_count, is_region_entry, is_gap_region
SEGMENT_TYPES = (int, int, int, bool, bool, bool)


class ReportError(ValueError):
    """The coverage JSON cannot be turned into a trustworthy LCOV report."""


def require(condition, message):
    if not condition:
        raise ReportError(message)


def checked_segments(segments, filename):
    """The segments of one file: six typed fields each, in source order."""
    require(isinstance(segments, list), f"{filename}: segments must be a list")
    previous = None
    for segment in segments:
        require(
            isinstance(segment, list) and tuple(map(type, segment)) == SEGMENT_TYPES,
            f"{filename}: a segment must hold {len(SEGMENT_TYPES)} typed fields",
        )
        line, column, count = segment[:3]
        require(line > 0 and column > 0 and count >= 0, f"{filename}: segment value out of range")
        # LLVM repeats a position only after a segment that has no count.
        require(
            previous is None or (line, column) > (previous[0], previous[1])
            or ((line, column) == (previous[0], previous[1]) and not previous[3]),
            f"{filename}: segments are out of order",
        )
        previous = segment
    return segments


def line_counts(segments):
    """(line, execution count) of every mapped line, as LLVM's LineCoverageStats does."""
    by_line = {line: list(group) for line, group in itertools.groupby(segments, key=lambda s: s[0])}
    if not by_line:
        return
    wrapped = None
    for line in range(segments[0][0], segments[-1][0] + 1):
        here = by_line.get(line, [])
        starts = [count for _, _, count, has_count, entry, gap in here if has_count and entry and not gap]
        skipped = bool(here) and not here[0][3] and here[0][4]
        wrapped_count = wrapped is not None and wrapped[3]
        if (not skipped and (wrapped_count or starts)) or any(s[3] and s[4] for s in here):
            yield line, max([0 if wrapped is None else wrapped[2], *starts])
        if here:
            wrapped = here[-1]


def line_summary(entry, filename):
    summary = entry.get("summary")
    lines = summary.get("lines") if isinstance(summary, dict) else None
    require(isinstance(lines, dict), f"{filename}: missing line summary")
    found, hit = lines.get("count"), lines.get("covered")
    require(
        type(found) is int and type(hit) is int and 0 <= hit <= found,
        f"{filename}: invalid line summary",
    )
    return found, hit


def lcov(report):
    """The LCOV text of a parsed llvm-cov JSON export."""
    require(isinstance(report, dict), "the report must be an object")
    require(report.get("type") == EXPORT_TYPE, "unknown coverage export type")
    require(report.get("version") == EXPORT_VERSION, "unknown coverage export version")
    data = report.get("data")
    require(
        isinstance(data, list) and len(data) == 1 and isinstance(data[0], dict),
        "the report must hold exactly one export",
    )
    files = data[0].get("files")
    require(isinstance(files, list) and files, "the report has no files")
    output, seen, lines_written = [], set(), 0
    for entry in files:
        require(isinstance(entry, dict), "a file entry must be an object")
        filename = entry.get("filename")
        require(
            isinstance(filename, str) and filename and not any(c in filename for c in "\0\r\n"),
            "a filename must be nonempty text without control characters",
        )
        require(filename not in seen, f"{filename}: duplicate file")
        seen.add(filename)
        records = [f"DA:{line},{count}" for line, count in
                   line_counts(checked_segments(entry.get("segments"), filename))]
        found, hit = line_summary(entry, filename)
        lines_written += len(records)
        output += [f"SF:{filename}", *records, f"LF:{found}", f"LH:{hit}", "end_of_record"]
    require(lines_written > 0, "the report has no measured line")
    return "\n".join(output) + "\n"


def write_atomically(path, text):
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.replace(temporary, path)
    finally:
        pathlib.Path(temporary).unlink(missing_ok=True)


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=pathlib.Path, help="llvm-cov JSON export")
    parser.add_argument("output", type=pathlib.Path, help="LCOV file to write")
    args = parser.parse_args(arguments)
    try:
        require(args.output.resolve() != args.report.resolve(), "the output must not overwrite the report")
        write_atomically(args.output, lcov(json.loads(args.report.read_bytes())))
    except (ReportError, OSError, UnicodeError, json.JSONDecodeError) as error:
        print(f"coverage LCOV: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
