#!/usr/bin/env python3
"""Read the provider's describe records into the digests that PCR1 names.

The SDY1 the provider signed at its first describe and the SPM1 it was admitted from are the
two inputs. This module only reads them: the record layout, the self-digests and the SDY1's
binding to the SPM1 are authenticated by `check_provider_describe`, which runs first, and no
signature is verified here. A digest field may be zero for the same reason: PCR1 refuses a zero
digest when the report is built. The decoder reads only the definite-length unsigned integers, byte strings, text
strings and arrays that those records hold, and only in their shortest deterministic form.
"""

from __future__ import annotations

import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import generate_pmf1_golden_vectors as golden  # noqa: E402
from provider_conformance_report import ConformanceSubject  # noqa: E402

CAPABILITY_SET_DOMAIN = b"PiglorOS.ProviderCapabilitySet.v1\0"
MAX_DEPTH = 4
DIGEST_BYTES = 32
SIGNATURE_BYTES = 64
# The width of an item head's argument, and the least value that needs it.
ARGUMENT_WIDTHS = {24: (1, 24), 25: (2, 1 << 8), 26: (4, 1 << 16), 27: (8, 1 << 32)}
SDY1_FIELDS = 8
SPM1_FIELDS = 18


class RecordError(ValueError):
    """The record is not the exact deterministic encoding of a provider record."""


def argument(data: bytes, at: int, info: int) -> tuple[int, int]:
    """The integer argument of an item head and the offset after it."""
    if info < 24:
        return info, at
    width, least = ARGUMENT_WIDTHS.get(info, (0, 0))
    if not width or at + width > len(data):
        raise RecordError("unsupported or truncated item head")
    value = int.from_bytes(data[at : at + width], "big")
    if value < least:
        raise RecordError("an item head is not in its shortest form")
    return value, at + width


def item(data: bytes, at: int, depth: int) -> tuple[object, int]:
    """One item at `at` and the offset after it."""
    if depth < 0 or at >= len(data):
        raise RecordError("the record is too deep or truncated")
    major = data[at] >> 5
    count, at = argument(data, at + 1, data[at] & 31)
    if major == 0:
        return count, at
    if major in (2, 3):
        chunk = data[at : at + count]
        if len(chunk) != count:
            raise RecordError("a string is truncated")
        return (chunk if major == 2 else text(chunk)), at + count
    if major == 4 and count <= len(data) - at:
        items = []
        for _ in range(count):
            value, at = item(data, at, depth - 1)
            items.append(value)
        return items, at
    raise RecordError("an item is not an integer, string or array")


def text(chunk: bytes) -> str:
    try:
        return chunk.decode("utf-8")
    except UnicodeDecodeError as error:
        raise RecordError("a text string is not UTF-8") from error


def decode(data: bytes) -> object:
    """The one item `data` holds, in the form the deterministic encoding gives it."""
    value, end = item(data, 0, MAX_DEPTH)
    if end != len(data):
        raise RecordError("bytes follow the record")
    return value


def digest_field(value: object) -> bytes:
    if not isinstance(value, bytes) or len(value) != DIGEST_BYTES:
        raise RecordError("a digest field is not 32 bytes")
    return value


def unsigned_fields(record: bytes, magic: str, count: int) -> tuple[list, bytes]:
    """The unsigned array and the self-digest of a signed `[unsigned, digest, signature]` record."""
    signed = decode(record)
    if not isinstance(signed, list) or len(signed) != 3 or not isinstance(signed[0], list):
        raise RecordError(f"{magic} is not a three element record")
    fields = signed[0]
    digest_field(signed[1])
    if not isinstance(signed[2], bytes) or len(signed[2]) != SIGNATURE_BYTES:
        raise RecordError(f"{magic} has no 64-byte signature")
    if len(fields) != count or fields[:2] != [magic, 1]:
        raise RecordError(f"{magic} is not a version 1 record of {count} fields")
    return fields, signed[1]


def is_capability(value: object) -> bool:
    return (isinstance(value, list) and len(value) == 3 and isinstance(value[0], str)
            and all(isinstance(number, int) for number in value[1:]))


def capability_set_digest(capabilities: object) -> bytes:
    """The digest of the SPM1 capability array: each capability's id, version and strength."""
    if not isinstance(capabilities, list) or not capabilities \
            or not all(is_capability(capability) for capability in capabilities):
        raise RecordError("SPM1 does not name capabilities as ids, versions and strengths")
    return golden.blake3(CAPABILITY_SET_DOMAIN + golden.cbor(capabilities))


def conformance_subject(sdy1: bytes, spm1: bytes) -> ConformanceSubject:
    """The tested provider's digests, from its first describe and the SPM1 it names."""
    response, _ = unsigned_fields(sdy1, "SDY1", SDY1_FIELDS)
    manifest, _ = unsigned_fields(spm1, "SPM1", SPM1_FIELDS)
    binary = digest_field(response[4])
    if digest_field(manifest[5]) != binary:
        raise RecordError("the SDY1 and the SPM1 do not name the same provider")
    return ConformanceSubject(
        provider_binary_digest=binary,
        public_contract_digest=digest_field(manifest[6]),
        capability_set_digest=capability_set_digest(manifest[8]),
        required_hcp1_feature_set_digest=digest_field(manifest[16]),
        tested_hcp1_digest=digest_field(response[5]),
    )
