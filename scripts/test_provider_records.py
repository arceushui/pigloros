#!/usr/bin/env python3
"""Tests for reading the provider's describe records into the PCR1 subject."""

from __future__ import annotations

import unittest

import generate_pmf1_golden_vectors as golden
import provider_records as records

REQUEST_ID = b"pigloros-216-sdq"
BINARY = b"\x11" * 32
CONTRACT = b"\x22" * 32
FEATURES = b"\x33" * 32
HCP1 = b"\x44" * 32
CAPABILITIES = [["sandbox.execute", 1, 2], ["sandbox.cancel", 300, 70000]]


def signed(magic: str, fields: list) -> bytes:
    """A signed three element record whose digest covers its unsigned array."""
    unsigned = golden.cbor(fields)
    digest = golden.blake3(f"PiglorOS.{magic}.v1\0".encode() + unsigned)
    return golden.cbor([fields, digest, b"\x09" * 64])


def spm1_fields(**changes) -> list:
    fields = {
        "binary": BINARY, "contract": CONTRACT, "capabilities": CAPABILITIES, "features": FEATURES,
        **changes,
    }
    return [
        "SPM1", 1, "provider", b"\x01" * 32, b"\x02" * 32, fields["binary"], fields["contract"],
        "runtime-key", fields["capabilities"], [0, 1], b"\x05" * 32, b"\x06" * 32, b"\x07" * 32,
        b"\x08" * 32, 9, b"\x0a" * 32, fields["features"], "release-key",
    ]


def spm1_bytes(**changes) -> bytes:
    return signed("SPM1", spm1_fields(**changes))


def spm1_digest(spm1: bytes) -> bytes:
    return records.decode(spm1)[1]


def sdy1_fields_of(sdy1: bytes) -> list:
    return records.decode(sdy1)[0]


def sdy1_bytes(spm1: bytes, binary: bytes = BINARY, request_id: bytes = REQUEST_ID) -> bytes:
    return signed("SDY1", ["SDY1", 1, request_id, spm1_digest(spm1), binary, HCP1, b"\x55" * 32, "runtime-key"])


def expected_capability_digest() -> bytes:
    return golden.blake3(b"PiglorOS.ProviderCapabilitySet.v1\0" + golden.cbor(CAPABILITIES))


class DecoderTests(unittest.TestCase):
    def test_every_supported_item_round_trips_in_its_shortest_form(self) -> None:
        for value in (0, 23, 24, 255, 256, 65535, 65536, 2**32 - 1, 2**32, 2**64 - 1,
                      b"", b"\x00" * 24, "", "texté", [], [[1, [b"x", "y"]]]):
            with self.subTest(value=value):
                self.assertEqual(records.decode(golden.cbor(value)), value)

    def test_a_malformed_or_unsupported_encoding_is_refused(self) -> None:
        cases = {
            "empty": b"",
            "truncated head": b"\x19\x01",
            "truncated string": b"\x42\x00",
            "not shortest, one byte": b"\x18\x05",
            "not shortest, two bytes": b"\x19\x00\xff",
            "not shortest, four bytes": b"\x1a\x00\x00\xff\xff",
            "not shortest, eight bytes": b"\x1b\x00\x00\x00\x00\xff\xff\xff\xff",
            "indefinite array": b"\x9f\x01\xff",
            "negative integer": b"\x20",
            "map": b"\xa0",
            "tag": b"\xc0\x00",
            "simple value": b"\xf5",
            "trailing byte": b"\x01\x00",
            "text that is not UTF-8": b"\x61\xff",
            "array longer than the rest": b"\x83\x01",
            "array deeper than the records": b"\x81" * (records.MAX_DEPTH + 1) + b"\x01",
        }
        for name, encoding in cases.items():
            with self.subTest(name), self.assertRaises(records.RecordError):
                records.decode(encoding)

    def test_nesting_to_the_depth_limit_is_accepted(self) -> None:
        nested = b"\x81" * records.MAX_DEPTH + b"\x01"
        self.assertEqual(records.decode(nested), [[[[1]]]])


class SubjectTests(unittest.TestCase):
    def test_the_subject_is_the_five_digests_pcr1_names(self) -> None:
        spm1 = spm1_bytes()
        subject = records.conformance_subject(sdy1_bytes(spm1), spm1)
        self.assertEqual(subject.provider_binary_digest, BINARY)
        self.assertEqual(subject.public_contract_digest, CONTRACT)
        self.assertEqual(subject.capability_set_digest, expected_capability_digest())
        self.assertEqual(subject.required_hcp1_feature_set_digest, FEATURES)
        self.assertEqual(subject.tested_hcp1_digest, HCP1)

    def test_the_capability_digest_covers_exactly_the_id_version_and_strength(self) -> None:
        spm1 = spm1_bytes(capabilities=[["sandbox.execute", 1, 3], CAPABILITIES[1]])
        subject = records.conformance_subject(sdy1_bytes(spm1), spm1)
        self.assertNotEqual(subject.capability_set_digest, expected_capability_digest())

    def refused(self, sdy1: bytes, spm1: bytes) -> None:
        with self.assertRaises(records.RecordError):
            records.conformance_subject(sdy1, spm1)

    def test_records_that_do_not_name_one_provider_are_refused(self) -> None:
        spm1 = spm1_bytes()
        self.refused(sdy1_bytes(spm1, binary=b"\x66" * 32), spm1)
        self.refused(sdy1_bytes(spm1_bytes(binary=b"\x66" * 32)), spm1)

    def test_records_of_the_wrong_shape_are_refused(self) -> None:
        spm1 = spm1_bytes()
        sdy1 = sdy1_bytes(spm1)
        other = golden.cbor
        self.refused(sdy1, sdy1)
        self.refused(spm1, spm1)
        self.refused(other([1, 2]), spm1)
        self.refused(other([sdy1_fields_of(sdy1), b"\x00" * 32, b"\x00" * 64, b""]), spm1)
        self.refused(other([1, b"\x00" * 32, b"\x00" * 64]), spm1)
        self.refused(other([["SDY1", 1], b"\x00" * 31, b"\x00" * 64]), spm1)
        self.refused(other([["SDY1", 1], b"\x00" * 32, b"\x00" * 63]), spm1)
        self.refused(signed("SDY1", ["SDY1", 2, REQUEST_ID, spm1_digest(spm1), BINARY, HCP1, b"\x55" * 32, "k"]), spm1)
        self.refused(signed("SDY1", ["SDY1", 1, REQUEST_ID, spm1_digest(spm1), BINARY, HCP1, b"\x55" * 32]), spm1)
        self.refused(sdy1, signed("SPM1", spm1_fields()[:-1]))

    def test_a_digest_field_that_is_not_32_bytes_is_refused(self) -> None:
        for change in ({"contract": b"\x22" * 31}, {"features": "text"}, {"binary": b"\x11" * 33}):
            with self.subTest(change=sorted(change)):
                spm1 = spm1_bytes(**change)
                self.refused(sdy1_bytes(spm1), spm1)

    def test_capabilities_that_are_not_ids_versions_and_strengths_are_refused(self) -> None:
        for capabilities in ([], "none", [["id", 1]], [["id", 1, 2, 3]], [[1, 1, 2]], [["id", "1", 2]],
                             [["id", 1, b"x"]], ["id"]):
            with self.subTest(capabilities=capabilities):
                spm1 = spm1_bytes(capabilities=capabilities)
                self.refused(sdy1_bytes(spm1), spm1)


if __name__ == "__main__":
    unittest.main()
