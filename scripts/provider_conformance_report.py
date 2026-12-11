#!/usr/bin/env python3
"""Assemble the unsigned PCR1 subject for each architecture.

Usage:
    python3 scripts/provider_conformance_report.py          # rewrite the vectors
    python3 scripts/provider_conformance_report.py --check  # verify them
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from collections.abc import Mapping
from typing import NamedTuple

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import generate_pmf1_golden_vectors as golden  # noqa: E402

ROOT = HERE.parent
VECTORS = ROOT / "crates/pos-conformance/tests/vectors"
CASES_VECTOR = VECTORS / "provider-cases-v1.json"
PCF1_DIGEST_VECTOR = VECTORS / "pcf1-digest-v1.hex"
PCR1_VECTOR = VECTORS / "pcr1-unsigned-v1.json"
PCF1_DOMAIN = b"PiglorOS.PCF1.Manifest.v1\0"
PCR1_DOMAIN = b"PiglorOS.PCR1.v1\0"
ARCHITECTURE_CODES = {"x86_64": 0, "aarch64": 1}
MAX_KEY_ID_BYTES = 128
DIGEST_BYTES = 32
VECTOR_KEY_ID = "vector-reviewer"


class ReportError(Exception):
    """The report cannot be assembled from what the evidence holds."""


class ConformanceSubject(NamedTuple):
    """The digests of one architecture's tested provider, in PCR1 field order."""

    provider_binary_digest: bytes
    public_contract_digest: bytes
    capability_set_digest: bytes
    required_hcp1_feature_set_digest: bytes
    tested_hcp1_digest: bytes


class Pcr1Unsigned(NamedTuple):
    """The canonical PCR1-U encoding and the digest the reviewer signs."""

    architecture: str
    encoding: bytes
    report_digest: bytes


def domain_digest(domain: bytes, data: bytes) -> bytes:
    return golden.blake3(domain + data)


def pcf1_digest(manifest_text: bytes) -> bytes:
    return domain_digest(PCF1_DOMAIN, manifest_text)


def require_digest(name: str, value: object) -> bytes:
    if not isinstance(value, bytes) or len(value) != DIGEST_BYTES or not any(value):
        raise ReportError(f"{name} is not a nonzero {DIGEST_BYTES}-byte digest")
    return value


def require_key_id(key_id: str) -> str:
    try:
        length = len(key_id.encode("utf-8"))
    except UnicodeEncodeError as error:
        raise ReportError("the reviewer key id is not valid text") from error
    if not 0 < length <= MAX_KEY_ID_BYTES:
        raise ReportError("the reviewer key id is empty or too long")
    return key_id


def pcr1_unsigned(
    architecture: str,
    subject: ConformanceSubject | None,
    pcf1: bytes,
    reviewer_key_id: str,
) -> Pcr1Unsigned:
    """PCR1-U for one architecture; absent evidence is a failure, never a default."""
    if architecture not in ARCHITECTURE_CODES:
        raise ReportError(f"unknown architecture {architecture}")
    if subject is None:
        raise ReportError(f"no provider evidence captured for {architecture}")
    digests = [require_digest(name, getattr(subject, name)) for name in subject._fields]
    record = [
        "PCR1",
        1,
        require_digest("pcf1_digest", pcf1),
        *digests[:4],
        ARCHITECTURE_CODES[architecture],
        digests[4],
        0,
        require_key_id(reviewer_key_id),
    ]
    encoding = golden.cbor(record)
    return Pcr1Unsigned(architecture, encoding, domain_digest(PCR1_DOMAIN, encoding))


def pcr1_unsigned_all(
    subjects: Mapping[str, ConformanceSubject | None],
    pcf1: bytes,
    reviewer_key_id: str,
) -> list[Pcr1Unsigned]:
    """One PCR1-U per supported architecture; a missing or extra one is a failure."""
    if subjects.keys() != ARCHITECTURE_CODES.keys():
        raise ReportError("the evidence does not cover exactly the supported architectures")
    return [
        pcr1_unsigned(architecture, subjects[architecture], pcf1, reviewer_key_id)
        for architecture in ARCHITECTURE_CODES
    ]


def vector_subjects() -> dict[str, ConformanceSubject]:
    """Fixed digests, distinct per architecture and field, for the cross-language vector."""
    return {
        architecture: ConformanceSubject(
            *(bytes([base + offset]) * DIGEST_BYTES for offset in range(5))
        )
        for architecture, base in (("x86_64", 0x10), ("aarch64", 0x20))
    }


def render_vector(pcf1: bytes) -> str:
    reports = pcr1_unsigned_all(vector_subjects(), pcf1, VECTOR_KEY_ID)
    document = {
        "reviewer_key_id": VECTOR_KEY_ID,
        "pcf1_digest": pcf1.hex(),
        "reports": [
            {
                "architecture": report.architecture,
                "subject": {
                    name: value.hex()
                    for name, value in vector_subjects()[report.architecture]._asdict().items()
                },
                "encoding": report.encoding.hex(),
                "report_digest": report.report_digest.hex(),
            }
            for report in reports
        ],
    }
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def stale_outputs(outputs: list[tuple[pathlib.Path, str]]) -> list[pathlib.Path]:
    return [path for path, text in outputs if not path.exists() or path.read_text() != text]


def report_stale(stale: list[pathlib.Path]) -> int:
    for path in stale:
        print(f"{path} is stale; rerun {pathlib.Path(__file__).name}", file=sys.stderr)
    return 1 if stale else 0


def write_outputs(outputs: list[tuple[pathlib.Path, str]]) -> None:
    for path, text in outputs:
        path.write_text(text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="verify the committed vectors")
    arguments = parser.parse_args(argv)
    golden.self_test()
    pcf1 = pcf1_digest(CASES_VECTOR.read_bytes())
    outputs = [(PCF1_DIGEST_VECTOR, pcf1.hex() + "\n"), (PCR1_VECTOR, render_vector(pcf1))]
    if arguments.check:
        return report_stale(stale_outputs(outputs))
    write_outputs(outputs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
