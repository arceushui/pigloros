#!/usr/bin/env python3
"""Regression tests for the independent TME2 timeout proof oracle."""

import unittest

from qemu_timeout_proof import (
    WATCHDOG_GRACE_NS,
    CborValue,
    TimeoutProofError,
    check_timeout_proof,
    tme2_binding,
)


INVOCATION = bytes(range(16))
DIGEST = bytes(range(32))
RUNNING_START = 20_000_000_000
TERMINAL_TIME = 25_000_000_000
STOP_CHECKED = 26_000_000_000
ACTIVE_EXIT = 24_000_000_000
WATCHDOG_DEADLINE = 25_000_000_000
STOP_WINDOW = 60_000_000_000
MAX_U64 = (1 << 64) - 1

# Independent names for the TME2 wire positions exercised below.
TME2_FIELD_COUNT = 29
HEADER_FIELD_COUNT = 7
FORMAT_MARKER_INDEX = 0
FORMAT_VERSION_INDEX = 1
OUTCOME_FIELD = 6
TERMINAL_REQUESTED_FIELD = 9
TERMINAL_OBSERVED_FIELD = 11
SERVICE_FACTS_FIELD = 13
WATCHDOG_DEADLINE_FIELD = 22
CLEANUP_FIELD = 24
RUNTIME_TIMEOUT_PROOF_FIELD = 28
PROOF_INVOCATION_INDEX = 0
PROOF_RUNNING_INDEX = 1
PROOF_STOP_POST_INDEX = 2
PROOF_ACTIVE_EXIT_INDEX = 3
PROOF_SETTINGS_INDEX = 4
RUNNING_STARTED_AT_INDEX = 0
RUNNING_CHECKED_AT_INDEX = 1
RUNNING_STATE_INDEX = 2
RUNNING_RESULT_INDEX = 3
STOP_POST_CHECKED_AT_INDEX = 0
STOP_POST_STATE_INDEX = 1
STOP_POST_CONTROL_PID_INDEX = 2
STOP_POST_SERVICE_INDEX = 3
SERVICE_RESULT_INDEX = 0
SERVICE_EXIT_STATUS_INDEX = 2
PROOF_ABSENT_PATH = (RUNTIME_TIMEOUT_PROOF_FIELD,)
NON_TIMEOUT_OUTCOME_PATH = (OUTCOME_FIELD,)
SERVICE_FACTS_PATH = (SERVICE_FACTS_FIELD,)
PROOF_STOP_POST_CHECKED_AT_PATH = (
    RUNTIME_TIMEOUT_PROOF_FIELD,
    PROOF_STOP_POST_INDEX,
    STOP_POST_CHECKED_AT_INDEX,
)
PROOF_STOP_POST_CONTROL_PID_PATH = (
    RUNTIME_TIMEOUT_PROOF_FIELD,
    PROOF_STOP_POST_INDEX,
    STOP_POST_CONTROL_PID_INDEX,
)
PROOF_STOP_POST_STATE_PATH = (
    RUNTIME_TIMEOUT_PROOF_FIELD,
    PROOF_STOP_POST_INDEX,
    STOP_POST_STATE_INDEX,
)
PROOF_STOP_POST_RESULT_PATH = (
    RUNTIME_TIMEOUT_PROOF_FIELD,
    PROOF_STOP_POST_INDEX,
    STOP_POST_SERVICE_INDEX,
    SERVICE_RESULT_INDEX,
)
PROOF_STOP_POST_EXIT_STATUS_PATH = (
    RUNTIME_TIMEOUT_PROOF_FIELD,
    PROOF_STOP_POST_INDEX,
    STOP_POST_SERVICE_INDEX,
    SERVICE_EXIT_STATUS_INDEX,
)
PROOF_RUNNING_STARTED_AT_PATH = (
    RUNTIME_TIMEOUT_PROOF_FIELD,
    PROOF_RUNNING_INDEX,
    RUNNING_STARTED_AT_INDEX,
)
PROOF_RUNNING_CHECKED_AT_PATH = (
    RUNTIME_TIMEOUT_PROOF_FIELD,
    PROOF_RUNNING_INDEX,
    RUNNING_CHECKED_AT_INDEX,
)
PROOF_ACTIVE_EXIT_PATH = (RUNTIME_TIMEOUT_PROOF_FIELD, PROOF_ACTIVE_EXIT_INDEX)
CLEANUP_FINISHED_PATH = (CLEANUP_FIELD, 2)
TERMINAL_OBSERVED_AT_PATH = (TERMINAL_OBSERVED_FIELD, 1)
WATCHDOG_DEADLINE_PATH = (WATCHDOG_DEADLINE_FIELD,)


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
    fields: list[CborValue] = [None] * TME2_FIELD_COUNT
    fields[:HEADER_FIELD_COUNT] = ["TME2", 1, INVOCATION, DIGEST, DIGEST, DIGEST, 2]
    fields[TERMINAL_REQUESTED_FIELD] = [INVOCATION, [[0, 22], 23]]
    fields[TERMINAL_OBSERVED_FIELD] = [
        [[0, 22], 23],
        TERMINAL_TIME,
        [b"fixture source"] * 4,
    ]
    fields[SERVICE_FACTS_FIELD] = [3, 2, 15]
    fields[WATCHDOG_DEADLINE_FIELD] = WATCHDOG_DEADLINE
    fields[CLEANUP_FIELD] = [0, 0, 81_000_000_000]
    fields[RUNTIME_TIMEOUT_PROOF_FIELD] = [
        INVOCATION,
        [RUNNING_START, RUNNING_START + 20, "running", 0],
        [STOP_CHECKED, "stop-post", 349, [3, 2, 15]],
        ACTIVE_EXIT,
        ["exec", "main", "none", "no", 0, "terminate", False, False],
    ]
    return fields


def record(
    changes: dict[tuple[int, ...], CborValue] | None = None, digest: bytes = DIGEST
) -> bytes:
    fields = timeout_fields()
    for path, value in (changes or {}).items():
        target = fields
        for index in path[:-1]:
            child = target[index]
            assert isinstance(child, list)
            target = child
        target[path[-1]] = value
    return encode([fields, digest])


class TimeoutProofTests(unittest.TestCase):
    def test_released_timeout_accepts_one_nanosecond_before_stop_timer(self):
        self.assertTrue(check_timeout_proof(record()))
        self.assertTrue(check_timeout_proof(record({
            PROOF_STOP_POST_CHECKED_AT_PATH: RUNNING_START + STOP_WINDOW - 1,
            PROOF_STOP_POST_CONTROL_PID_PATH: (1 << 32) - 1,
        })))

    def test_timeout_proof_is_required_exactly_for_a_released_timeout(self):
        self.assertFalse(
            check_timeout_proof(
                record({SERVICE_FACTS_PATH: [0, 1, 0], PROOF_ABSENT_PATH: None})
            )
        )
        self.assertFalse(
            check_timeout_proof(
                record({NON_TIMEOUT_OUTCOME_PATH: 1, PROOF_ABSENT_PATH: None})
            )
        )
        for changes in (
            {PROOF_ABSENT_PATH: None},
            {NON_TIMEOUT_OUTCOME_PATH: 1},
            {SERVICE_FACTS_PATH: [0, 1, 0]},
        ):
            with self.subTest(changes=changes), self.assertRaises(TimeoutProofError):
                check_timeout_proof(record(changes))

    def test_proof_must_bind_the_invocation_service_and_qualified_profile(self):
        cases = (
            ((RUNTIME_TIMEOUT_PROOF_FIELD, PROOF_INVOCATION_INDEX), b"foreign process!"),
            (PROOF_STOP_POST_EXIT_STATUS_PATH, 9),
            (PROOF_STOP_POST_RESULT_PATH, False),
            (PROOF_STOP_POST_CONTROL_PID_PATH, 0),
            (PROOF_STOP_POST_CONTROL_PID_PATH, 1 << 32),
            (PROOF_STOP_POST_STATE_PATH, "stop-sigterm"),
            ((RUNTIME_TIMEOUT_PROOF_FIELD, PROOF_RUNNING_INDEX, RUNNING_STATE_INDEX), "start"),
            ((RUNTIME_TIMEOUT_PROOF_FIELD, PROOF_RUNNING_INDEX, RUNNING_RESULT_INDEX), False),
            ((RUNTIME_TIMEOUT_PROOF_FIELD, PROOF_SETTINGS_INDEX, 4), False),
            ((RUNTIME_TIMEOUT_PROOF_FIELD, PROOF_SETTINGS_INDEX, 6), 0),
            ((RUNTIME_TIMEOUT_PROOF_FIELD, PROOF_SETTINGS_INDEX, 7), True),
            ((RUNTIME_TIMEOUT_PROOF_FIELD, PROOF_SETTINGS_INDEX), []),
        )
        for path, value in cases:
            with self.subTest(path=path, value=value), self.assertRaises(TimeoutProofError):
                check_timeout_proof(record({path: value}))
        with self.assertRaises(TimeoutProofError):
            check_timeout_proof(
                record(
                    {
                        (TERMINAL_REQUESTED_FIELD, 0): bytes(16),
                        (RUNTIME_TIMEOUT_PROOF_FIELD, PROOF_INVOCATION_INDEX): bytes(16),
                    }
                )
            )
        with self.assertRaises(TimeoutProofError):
            check_timeout_proof(record(digest=bytes(32)))

    def test_each_temporal_constraint_is_enforced(self):
        cases = (
            ({PROOF_STOP_POST_CHECKED_AT_PATH: RUNNING_START + STOP_WINDOW}, "stop timeout"),
            ({PROOF_RUNNING_CHECKED_AT_PATH: RUNNING_START - 1}, "out of order"),
            ({PROOF_RUNNING_CHECKED_AT_PATH: TERMINAL_TIME + 1}, "out of order"),
            ({PROOF_STOP_POST_CHECKED_AT_PATH: TERMINAL_TIME - 1}, "out of order"),
            (
                {PROOF_ACTIVE_EXIT_PATH: RUNNING_START - 1, WATCHDOG_DEADLINE_PATH: RUNNING_START},
                "running-to-terminal",
            ),
            ({PROOF_ACTIVE_EXIT_PATH: TERMINAL_TIME + 1}, "running-to-terminal"),
            ({PROOF_ACTIVE_EXIT_PATH: ACTIVE_EXIT - 1}, "corroborate"),
            ({WATCHDOG_DEADLINE_PATH: 0}, "watchdog deadline"),
        )
        for changes, message in cases:
            with self.subTest(changes=changes), self.assertRaisesRegex(
                TimeoutProofError, message
            ):
                check_timeout_proof(record(changes))

    def test_cleanup_may_finish_before_the_stop_post_observation(self):
        self.assertTrue(check_timeout_proof(record({CLEANUP_FINISHED_PATH: STOP_CHECKED - 1})))
        self.assertTrue(check_timeout_proof(record({CLEANUP_FINISHED_PATH: 1})))

    def test_timeout_before_the_watchdog_deadline_is_rejected(self):
        with self.assertRaisesRegex(TimeoutProofError, "watchdog deadline"):
            check_timeout_proof(record({
                WATCHDOG_DEADLINE_PATH: ACTIVE_EXIT + WATCHDOG_GRACE_NS + 1,
            }))

    def test_deadline_corroboration_rejects_unsigned_addition_overflow(self):
        with self.assertRaisesRegex(TimeoutProofError, "corroborate"):
            check_timeout_proof(record({
                PROOF_RUNNING_STARTED_AT_PATH: MAX_U64 - 5,
                PROOF_RUNNING_CHECKED_AT_PATH: MAX_U64 - 4,
                PROOF_ACTIVE_EXIT_PATH: MAX_U64 - 3,
                TERMINAL_OBSERVED_AT_PATH: MAX_U64 - 2,
                PROOF_STOP_POST_CHECKED_AT_PATH: MAX_U64 - 1,
                CLEANUP_FINISHED_PATH: MAX_U64,
                WATCHDOG_DEADLINE_PATH: MAX_U64,
            }))

    def test_binding_reads_the_attempt_service_result_and_digest(self):
        digest = bytes(range(32))
        self.assertEqual(
            tme2_binding(record({(2,): INVOCATION}, digest)), (INVOCATION, 3, digest)
        )
        self.assertEqual(
            tme2_binding(record({SERVICE_FACTS_PATH: None}))[1], None
        )
        for changes in ({(2,): b"short"}, {(2,): bytes(16)}, {SERVICE_FACTS_PATH: [11, 0, 0]}):
            with self.subTest(changes=changes), self.assertRaises(TimeoutProofError):
                tme2_binding(record(changes))
        with self.assertRaises(TimeoutProofError):
            tme2_binding(record(digest=bytes(32)))
        with self.assertRaises(TimeoutProofError):
            tme2_binding(encode([timeout_fields(), bytes(31)]))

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
            record({(FORMAT_VERSION_INDEX,): True}),
            encode([timeout_fields()[:-1], bytes(32)]),
            encode([timeout_fields(), bytes(31)]),
        )
        for index, malformed in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(TimeoutProofError):
                check_timeout_proof(malformed)

    def test_a_retired_format_marker_is_refused(self):
        with self.assertRaises(TimeoutProofError):
            check_timeout_proof(record({(FORMAT_MARKER_INDEX,): "TME1"}))


if __name__ == "__main__":
    unittest.main()
