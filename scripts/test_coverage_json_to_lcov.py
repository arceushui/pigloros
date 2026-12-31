#!/usr/bin/env python3
"""Coverage JSON fixtures: LLVM's line rules hold, and every odd report is refused."""

from __future__ import annotations

import copy
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import coverage_json_to_lcov as converter
from merge_owner_bridge_lcov import records

SCRIPT = pathlib.Path(__file__).resolve().parent / "coverage_json_to_lcov.py"
NAME = "/work/crates/pos-core/src/lib.rs"


def start(line, column, count, *, gap=False):
    """A segment that enters a counted region."""
    return [line, column, count, True, True, gap]


def resume(line, column, count):
    """A segment that returns to an enclosing counted region."""
    return [line, column, count, True, False, False]


def skip(line, column):
    """A segment that enters a region compiled out."""
    return [line, column, 0, False, True, False]


def end(line, column):
    return [line, column, 0, False, False, False]


def entry(segments, name=NAME, found=1, hit=1):
    return {"filename": name, "segments": segments, "summary": {"lines": {"count": found, "covered": hit}}}


def report(*files):
    return {"type": converter.EXPORT_TYPE, "version": converter.EXPORT_VERSION,
            "data": [{"files": list(files) or [entry([start(1, 1, 1), end(1, 9)])]}]}


class LineRuleTests(unittest.TestCase):
    def assert_lines(self, segments, expected):
        self.assertEqual(list(converter.line_counts(segments)), expected)

    def test_a_wrapped_segment_counts_every_line_it_spans(self):
        self.assert_lines([start(1, 1, 5), end(3, 2)], [(1, 5), (2, 5), (3, 5)])

    def test_the_wrapped_segment_is_the_last_one_of_an_earlier_line(self):
        self.assert_lines([start(1, 1, 10), start(2, 3, 4), resume(2, 9, 6), end(4, 1)],
                          [(1, 10), (2, 10), (3, 6), (4, 6)])

    def test_a_gap_region_does_not_raise_the_count_of_its_line(self):
        self.assert_lines([start(1, 1, 5), start(2, 1, 9, gap=True), end(3, 1)], [(1, 5), (2, 5), (3, 9)])

    def test_a_line_with_only_a_gap_region_is_mapped_and_not_executed(self):
        self.assert_lines([start(1, 1, 9, gap=True), end(1, 5)], [(1, 0)])

    def test_a_skipped_region_unmaps_its_lines(self):
        self.assert_lines([start(1, 1, 5), skip(2, 1), resume(4, 1, 5), end(5, 2)], [(1, 5), (5, 5)])

    def test_a_region_entered_after_a_skipped_one_maps_the_line(self):
        self.assert_lines([skip(1, 1), start(1, 8, 7), end(1, 9)], [(1, 7)])

    def test_several_regions_on_one_line_report_the_highest_count(self):
        self.assert_lines([start(1, 1, 2), start(1, 5, 8), start(1, 9, 3), end(1, 12)], [(1, 8)])

    def test_zero_counts_stay_measured_lines(self):
        self.assert_lines([start(1, 1, 0), end(2, 2)], [(1, 0), (2, 0)])

    def test_a_position_may_repeat_after_a_segment_without_a_count(self):
        segments = [start(1, 1, 3), end(1, 4), start(1, 4, 6), end(1, 9)]
        self.assertEqual(converter.checked_segments(segments, NAME), segments)
        self.assert_lines(segments, [(1, 6)])

    def test_no_segments_give_no_lines(self):
        self.assert_lines([], [])


class ReportTests(unittest.TestCase):
    def test_records_hold_the_derived_lines_and_the_exported_summary(self):
        other = "/work/crates/pos-time/src/lib.rs"
        text = converter.lcov(report(entry([start(1, 1, 5), end(2, 1)], found=7, hit=3),
                                     entry([], name=other, found=0, hit=0)))
        self.assertEqual(text, f"SF:{NAME}\nDA:1,5\nDA:2,5\nLF:7\nLH:3\nend_of_record\n"
                               f"SF:{other}\nLF:0\nLH:0\nend_of_record\n")
        _, parsed = records(text.encode())
        self.assertEqual([(source, lines) for source, _, lines in parsed], [(NAME, 2), (other, 0)])

    def assert_refused(self, value, message):
        with self.assertRaisesRegex(converter.ReportError, message):
            converter.lcov(value)

    def test_an_unknown_export_is_refused(self):
        for key, value, message in (("type", "llvm.coverage.other", "export type"),
                                    ("type", None, "export type"),
                                    ("version", "3.2.0", "export version"),
                                    ("version", "2.0.1", "export version")):
            with self.subTest(key=key, value=value):
                self.assert_refused({**report(), key: value}, message)
        self.assert_refused([], "must be an object")

    def test_a_missing_or_empty_part_is_refused(self):
        for data, message in ((None, "exactly one export"), ([], "exactly one export"),
                              ([{"files": []}, {"files": []}], "exactly one export"),
                              ([[]], "exactly one export"), ([{}], "no files"),
                              ([{"files": []}], "no files"), ([{"files": {"a": 1}}], "no files"),
                              ([{"files": ["a"]}], "must be an object")):
            with self.subTest(data=data):
                self.assert_refused({**report(), "data": data}, message)

    def test_a_report_without_a_measured_line_is_refused(self):
        self.assert_refused(report(entry([])), "no measured line")
        self.assert_refused(report(entry([skip(1, 1), end(2, 1)])), "no measured line")

    def test_a_bad_filename_is_refused(self):
        for name in (None, "", 7, "a.rs\nSF:b.rs", "a\r.rs", "a\0.rs"):
            with self.subTest(name=name):
                self.assert_refused(report(entry([start(1, 1, 1)], name=name)), "filename")

    def test_a_duplicate_file_is_refused(self):
        one = entry([start(1, 1, 1), end(1, 2)])
        self.assert_refused(report(one, copy.deepcopy(one)), "duplicate file")

    def test_a_malformed_segment_is_refused(self):
        good = start(1, 1, 1)
        for segments, message in (
            (None, "must be a list"),
            ([tuple(good)], "typed fields"),
            ([good[:5]], "typed fields"),
            ([[*good, False]], "typed fields"),
            ([[1, 1, 1.0, True, True, False]], "typed fields"),
            ([[True, 1, 1, True, True, False]], "typed fields"),
            ([[1, 1, 1, 1, True, False]], "typed fields"),
            ([[0, 1, 1, True, True, False]], "out of range"),
            ([[1, 0, 1, True, True, False]], "out of range"),
            ([[1, 1, -1, True, True, False]], "out of range"),
        ):
            with self.subTest(segments=segments):
                self.assert_refused(report(entry(segments)), message)

    def test_segments_out_of_order_are_refused(self):
        for segments in ([start(2, 1, 1), end(1, 1)], [start(1, 5, 1), end(1, 4)],
                         [start(1, 1, 1), end(1, 1)]):
            with self.subTest(segments=segments):
                self.assert_refused(report(entry(segments)), "out of order")

    def test_a_missing_or_malformed_summary_is_refused(self):
        base = entry([start(1, 1, 1)])
        for summary in (None, {}, {"lines": None}):
            with self.subTest(summary=summary):
                self.assert_refused(report({**base, "summary": summary}), "missing line summary")
        for lines in ({}, {"count": 1}, {"count": "1", "covered": 1}, {"count": 1, "covered": True},
                      {"count": 1, "covered": 2}, {"count": 1, "covered": -1}):
            with self.subTest(lines=lines):
                self.assert_refused(report({**base, "summary": {"lines": lines}}), "invalid line summary")


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.input = self.root / "coverage.json"
        self.output = self.root / "coverage.lcov"
        self.input.write_text(json.dumps(report()), encoding="utf-8")

    def run_script(self, source=None, target=None):
        return subprocess.run([sys.executable, str(SCRIPT), str(source or self.input), str(target or self.output)],
                              capture_output=True, text=True, check=False)

    def names(self):
        return sorted(path.name for path in self.root.iterdir())

    def test_the_output_is_replaced_as_a_whole(self):
        self.output.write_text("stale\n", encoding="utf-8")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_text(encoding="utf-8"),
                         f"SF:{NAME}\nDA:1,1\nLF:1\nLH:1\nend_of_record\n")
        self.assertEqual(self.names(), ["coverage.json", "coverage.lcov"])

    def test_a_refused_report_writes_nothing(self):
        for content in (b"", b"{", b"\xff", json.dumps({**report(), "version": "9"}).encode()):
            with self.subTest(content=content):
                self.input.write_bytes(content)
                result = self.run_script()
                self.assertEqual(result.returncode, 1)
                self.assertIn("coverage LCOV:", result.stderr)
                self.assertEqual(self.names(), ["coverage.json"])

    def test_a_missing_report_and_an_overwritten_report_are_refused(self):
        self.assertEqual(self.run_script(source=self.root / "absent.json").returncode, 1)
        result = self.run_script(target=self.input)
        self.assertEqual(result.returncode, 1)
        self.assertIn("must not overwrite", result.stderr)
        self.assertEqual(json.loads(self.input.read_text(encoding="utf-8")), report())

    def test_a_failed_replacement_leaves_the_old_output_and_no_temporary_file(self):
        self.output.write_text("old\n", encoding="utf-8")
        with mock.patch.object(converter.os, "replace", side_effect=OSError("disk full")), \
                mock.patch.object(converter.sys, "stderr"):
            self.assertEqual(converter.main([str(self.input), str(self.output)]), 1)
        self.assertEqual(self.output.read_text(encoding="utf-8"), "old\n")
        self.assertEqual(self.names(), ["coverage.json", "coverage.lcov"])


if __name__ == "__main__":
    unittest.main()
