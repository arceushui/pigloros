#!/usr/bin/env python3
"""Tests for the PCR1-U assembly."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import tempfile
import unittest
from unittest import mock

import provider_conformance_report as report

SUBJECTS = report.vector_subjects()
PCF1 = report.pcf1_digest(report.CASES_VECTOR.read_bytes())
KEY_ID = report.VECTOR_KEY_ID


class DigestTests(unittest.TestCase):
    def test_the_pcf1_digest_is_domain_separated(self) -> None:
        self.assertEqual(report.pcf1_digest(b"x"), report.golden.blake3(b"PiglorOS.PCF1.Manifest.v1\0x"))
        self.assertNotEqual(report.pcf1_digest(b"x"), report.golden.blake3(b"x"))

    def test_the_committed_digest_copy_equals_the_manifest_digest(self) -> None:
        self.assertEqual(report.PCF1_DIGEST_VECTOR.read_text(), PCF1.hex() + "\n")


class BuilderTests(unittest.TestCase):
    def build(self, architecture="x86_64", subject=None, pcf1=PCF1, key_id=KEY_ID):
        subject = SUBJECTS[architecture] if subject is None else subject
        return report.pcr1_unsigned(architecture, subject, pcf1, key_id)

    def test_the_encoding_is_the_eleven_field_array_in_pcr1_order(self) -> None:
        built = self.build("aarch64")
        subject = SUBJECTS["aarch64"]
        expected = report.golden.cbor(
            [
                "PCR1",
                1,
                PCF1,
                subject.provider_binary_digest,
                subject.public_contract_digest,
                subject.capability_set_digest,
                subject.required_hcp1_feature_set_digest,
                1,
                subject.tested_hcp1_digest,
                0,
                KEY_ID,
            ]
        )
        self.assertEqual(built.encoding, expected)
        self.assertEqual(
            built.report_digest, report.golden.blake3(b"PiglorOS.PCR1.v1\0" + expected)
        )
        self.assertEqual(built.architecture, "aarch64")

    def test_the_two_architectures_differ(self) -> None:
        built = report.pcr1_unsigned_all(SUBJECTS, PCF1, KEY_ID)
        self.assertEqual([item.architecture for item in built], ["x86_64", "aarch64"])
        self.assertNotEqual(built[0].encoding, built[1].encoding)

    def test_absent_evidence_fails_closed(self) -> None:
        with self.assertRaisesRegex(report.ReportError, "no provider evidence"):
            report.pcr1_unsigned("x86_64", None, PCF1, KEY_ID)
        with self.assertRaisesRegex(report.ReportError, "exactly the supported"):
            report.pcr1_unsigned_all({"x86_64": SUBJECTS["x86_64"]}, PCF1, KEY_ID)
        with self.assertRaisesRegex(report.ReportError, "exactly the supported"):
            report.pcr1_unsigned_all({**SUBJECTS, "riscv64": SUBJECTS["x86_64"]}, PCF1, KEY_ID)
        with self.assertRaisesRegex(report.ReportError, "no provider evidence"):
            report.pcr1_unsigned_all({**SUBJECTS, "aarch64": None}, PCF1, KEY_ID)

    def test_an_unknown_architecture_is_refused(self) -> None:
        with self.assertRaisesRegex(report.ReportError, "unknown architecture"):
            self.build("riscv64", SUBJECTS["x86_64"])

    def test_every_digest_must_be_a_nonzero_32_byte_value(self) -> None:
        for name in report.ConformanceSubject._fields:
            for bad in (b"", b"\x01" * 31, b"\x01" * 33, bytes(32), "ab" * 32, None):
                subject = SUBJECTS["x86_64"]._replace(**{name: bad})
                with self.assertRaisesRegex(report.ReportError, name):
                    self.build(subject=subject)
        for bad in (bytes(32), b"\x01" * 31):
            with self.assertRaisesRegex(report.ReportError, "pcf1_digest"):
                self.build(pcf1=bad)

    def test_the_reviewer_key_id_is_bounded(self) -> None:
        for bad in ("", "k" * 129, "é" * 65, "\ud800"):
            with self.assertRaisesRegex(report.ReportError, "key id"):
                self.build(key_id=bad)
        self.build(key_id="k" * 128)


class VectorTests(unittest.TestCase):
    def test_the_committed_vector_is_what_the_builder_produces(self) -> None:
        self.assertEqual(report.PCR1_VECTOR.read_text(), report.render_vector(PCF1))

    def test_the_vector_lists_both_architectures_with_their_subjects(self) -> None:
        document = json.loads(report.render_vector(PCF1))
        self.assertEqual(document["pcf1_digest"], PCF1.hex())
        self.assertEqual([r["architecture"] for r in document["reports"]], ["x86_64", "aarch64"])
        first = document["reports"][0]
        self.assertEqual(first["subject"]["tested_hcp1_digest"], ("14" * 32))


class MainTests(unittest.TestCase):
    def run_main(self, arguments, directory):
        vectors = pathlib.Path(directory)
        with mock.patch.multiple(
            report,
            PCF1_DIGEST_VECTOR=vectors / "pcf1.hex",
            PCR1_VECTOR=vectors / "pcr1.json",
        ), contextlib.redirect_stderr(io.StringIO()) as error:
            return report.main(arguments), error.getvalue()

    def test_check_passes_after_a_rewrite_and_fails_when_stale(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(self.run_main(["--check"], directory)[0], 1)
            self.assertEqual(self.run_main([], directory), (0, ""))
            self.assertEqual(self.run_main(["--check"], directory), (0, ""))
            (pathlib.Path(directory) / "pcf1.hex").write_text("stale\n")
            code, message = self.run_main(["--check"], directory)
            self.assertEqual(code, 1)
            self.assertIn("pcf1.hex is stale", message)
            self.assertNotIn("pcr1.json", message)
            self.assertEqual(
                (pathlib.Path(directory) / "pcr1.json").read_text(), report.render_vector(PCF1)
            )


if __name__ == "__main__":
    unittest.main()
