#!/usr/bin/env python3
"""Regression tests for the independent TME2 timeout proof oracle."""

import unittest

from qemu_timeout_proof import (
    WATCHDOG_GRACE_NS,
    CborValue,
    TimeoutProofError,
    check_timeout_proof,
)


INVOCATION = bytes(range(16))
RUNNING_START = 20_000_000_000
TERMINAL_TIME = 25_000_000_000
STOP_CHECKED = 26_000_000_000
ACTIVE_EXIT = 24_000_000_000
WATCHDOG_DEADLINE = 25_000_000_000
STOP_WINDOW = 60_000_000_000
MAX_U64 = (1 << 64) - 1


def encoded_head(major: int, value: int) -> bytes:
    if value < 24:
        return bytes([major * 32 + value])
    for width, length in enumerate((1, 2, 4, 8), 24):
        if value < 1 << (8 * length):
            return bytes([major * 32 + width]) + value.to_bytes(length, "big")
    raise AssertionError("fixture integer is too large for CBOR")


def encode(value: CborValue) -> bytes:
    if value is None:
        return b"\xf6"
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return encoded_head(0, value)
    if isinstance(value, bytes):
        return encoded_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return encoded_head(3, len(raw)) + raw
    return encoded_head(4, len(value)) + b"".join(map(encode, value))


def timeout_fields() -> list[CborValue]:
    fields: list[CborValue] = [None] * 29
    fields[:7] = ["TME2", 1, bytes(16), bytes(32), bytes(32), bytes(32), 2]
    fields[9] = [INVOCATION, [[0, 22], 23]]
    fields[11] = [[[0, 22], 23], TERMINAL_TIME, [b"fixture source"] * 4]
    fields[13] = [3, 2, 15]
    fields[22] = WATCHDOG_DEADLINE
    fields[24] = [0, 0, 81_000_000_000]
    fields[28] = [
        INVOCATION,
        [RUNNING_START, RUNNING_START + 20, "running", 0],
        [STOP_CHECKED, "stop-post", 349, [3, 2, 15]],
        ACTIVE_EXIT,
        ["exec", "main", "none", "no", 0, "terminate", False, False],
    ]
    return fields


def record(changes: dict[tuple[int, ...], CborValue] | None = None) -> bytes:
    fields = timeout_fields()
    for path, value in (changes or {}).items():
        target = fields
        for index in path[:-1]:
            child = target[index]
            assert isinstance(child, list)
            target = child
        target[path[-1]] = value
    return encode([fields, bytes(32)])


class TimeoutProofTests(unittest.TestCase):
    def test_released_timeout_accepts_one_nanosecond_before_stop_timer(self):
        self.assertTrue(check_timeout_proof(record()))
        self.assertTrue(check_timeout_proof(record({
            (28, 2, 0): RUNNING_START + STOP_WINDOW - 1,
            (28, 2, 2): (1 << 32) - 1,
        })))

    def test_timeout_proof_is_required_exactly_for_a_released_timeout(self):
        self.assertFalse(check_timeout_proof(record({(13,): [0, 1, 0], (28,): None})))
        self.assertFalse(check_timeout_proof(record({(6,): 1, (28,): None})))
        for changes in ({(28,): None}, {(6,): 1}, {(13,): [0, 1, 0]}):
            with self.subTest(changes=changes), self.assertRaises(TimeoutProofError):
                check_timeout_proof(record(changes))

    def test_proof_must_bind_the_invocation_service_and_qualified_profile(self):
        cases = (
            ((28, 0), b"foreign process!"),
            ((28, 2, 3, 2), 9),
            ((28, 2, 3, 0), False),
            ((28, 2, 2), 0),
            ((28, 2, 2), 1 << 32),
            ((28, 2, 1), "stop-sigterm"),
            ((28, 1, 2), "start"),
            ((28, 1, 3), False),
            ((28, 4, 4), False),
            ((28, 4, 6), 0),
            ((28, 4, 7), True),
            ((28, 4), []),
        )
        for path, value in cases:
            with self.subTest(path=path, value=value), self.assertRaises(TimeoutProofError):
                check_timeout_proof(record({path: value}))

    def test_each_temporal_constraint_is_enforced(self):
        cases = (
            ((28, 2, 0), RUNNING_START + STOP_WINDOW),
            ((28, 1, 1), RUNNING_START - 1),
            ((28, 1, 1), TERMINAL_TIME + 1),
            ((28, 2, 0), TERMINAL_TIME - 1),
            ((24, 2), STOP_CHECKED - 1),
            ((28, 3), RUNNING_START - 1),
            ((28, 3), TERMINAL_TIME + 1),
            ((28, 3), ACTIVE_EXIT - 1),
            ((22,), 0),
        )
        for path, value in cases:
            with self.subTest(path=path, value=value), self.assertRaises(TimeoutProofError):
                check_timeout_proof(record({path: value}))

    def test_timeout_before_the_watchdog_deadline_is_rejected(self):
        with self.assertRaisesRegex(TimeoutProofError, "watchdog deadline"):
            check_timeout_proof(record({
                (22,): ACTIVE_EXIT + WATCHDOG_GRACE_NS + 1,
            }))

    def test_deadline_corroboration_rejects_unsigned_addition_overflow(self):
        with self.assertRaisesRegex(TimeoutProofError, "watchdog deadline"):
            check_timeout_proof(record({
                (28, 1, 0): MAX_U64 - 5,
                (28, 1, 1): MAX_U64 - 4,
                (28, 3): MAX_U64 - 3,
                (11, 1): MAX_U64 - 2,
                (28, 2, 0): MAX_U64 - 1,
                (24, 2): MAX_U64,
                (22,): MAX_U64,
            }))

    def test_decoder_refuses_invalid_or_unbounded_cbor(self):
        encoded = record()
        cases = (
            b"",
            encoded + b"\xf6",
            encoded[:-1],
            b"\x9f" + encoded[1:] + b"\xff",
            b"\x98\x02" + encoded[1:],
            b"\x9b" + b"\xff" * 8,
            b"\x5b" + b"\xff" * 8,
            b"\x81" * 14 + b"\xf6",
            b"x" * 65_537,
            record({(0,): "TME1"}),
            record({(1,): True}),
            encode([timeout_fields()[:-1], bytes(32)]),
            encode([timeout_fields(), bytes(31)]),
        )
        for index, malformed in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(TimeoutProofError):
                check_timeout_proof(malformed)


if __name__ == "__main__":
    unittest.main()
