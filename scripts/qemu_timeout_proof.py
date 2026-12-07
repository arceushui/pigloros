"""Independently recompute the encoded systemd timeout proof."""

from __future__ import annotations

from io import BytesIO
from typing import TypeAlias


MAX_RECORD_BYTES = 64 * 1024
MAX_DEPTH = 12
MAX_U64 = (1 << 64) - 1
WATCHDOG_GRACE_NS = 1_000_000_000
STOP_TIMEOUT_NS = 60_000_000_000
TME2_UNIT_INDEX = 9
TME2_TERMINAL_SNAPSHOT_INDEX = 11
TME2_WATCHDOG_DEADLINE_INDEX = 22
CborValue: TypeAlias = int | bytes | str | list["CborValue"] | bool | None


class TimeoutProofError(ValueError):
    """The record is malformed or its timeout proof does not hold."""


class _Cbor:
    """Decode the deterministic CBOR types used by TME2, within the record bounds."""

    def __init__(self, record: bytes):
        if not 0 < len(record) <= MAX_RECORD_BYTES:
            raise TimeoutProofError("TME2 is empty or exceeds 64 KiB")
        self.stream = BytesIO(record)
        self.size = len(record)

    def read(self) -> CborValue:
        value = self._value(0)
        if self.stream.tell() != self.size:
            raise TimeoutProofError("trailing bytes after TME2")
        return value

    def _take(self, size: int) -> bytes:
        if size > self.size - self.stream.tell():
            raise TimeoutProofError("truncated TME2")
        return self.stream.read(size)

    def _argument(self, width: int) -> int:
        if width < 24:
            return width
        if width > 27:
            raise TimeoutProofError("unsupported CBOR argument in TME2")
        width -= 24
        length = 1 << width
        value = int.from_bytes(self._take(length), "big")
        minimum = (24, 1 << 8, 1 << 16, 1 << 32)[width]
        if value < minimum:
            raise TimeoutProofError("nonminimal CBOR argument in TME2")
        return value

    def _value(self, depth: int) -> CborValue:
        if depth > MAX_DEPTH:
            raise TimeoutProofError("TME2 nesting exceeds its limit")
        major, width = divmod(self._take(1)[0], 32)
        if major == 7 and 20 <= width <= 22:
            return (False, True, None)[width - 20]
        if major not in (0, 2, 3, 4):
            raise TimeoutProofError("unsupported CBOR type in TME2")
        argument = self._argument(width)
        if major == 0:
            return argument
        if major == 2:
            return self._take(argument)
        if major == 3:
            try:
                return self._take(argument).decode("utf-8")
            except UnicodeDecodeError as error:
                raise TimeoutProofError("invalid CBOR text in TME2") from error
        if argument > self.size - self.stream.tell():
            raise TimeoutProofError("truncated TME2 array")
        return [self._value(depth + 1) for _ in range(argument)]


def _array(value: CborValue, size: int, label: str) -> list[CborValue]:
    if not isinstance(value, list) or len(value) != size:
        raise TimeoutProofError(f"invalid {label} array")
    return value


def _bytes(value: CborValue, size: int, label: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != size or not any(value):
        raise TimeoutProofError(f"invalid {label} byte string")
    return value


def _uint(value: CborValue, minimum: int, maximum: int, label: str) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise TimeoutProofError(f"invalid {label}")
    return value


def _service(value: CborValue, label: str) -> tuple[int, int, int]:
    result, exit_code, status = _array(value, 3, label)
    result = _uint(result, 0, 10, f"{label} result")
    exit_code = _uint(exit_code, 0, 3, f"{label} main exit code")
    minimum, maximum = {0: (0, 0), 1: (0, 255), 2: (1, 64), 3: (1, 64)}[exit_code]
    return result, exit_code, _uint(status, minimum, maximum, f"{label} main exit status")


def _profile(value: CborValue) -> None:
    actual = _array(value, 8, "timeout profile")
    # Type, ExitType, NotifyAccess, Restart, RuntimeRandomizedExtraUSec,
    # TimeoutStopFailureMode, followed by two defaults not named in the profile.
    expected = ("exec", "main", "none", "no", 0, "terminate", False, False)
    if any(
        type(fact) is not type(literal) or fact != literal
        for fact, literal in zip(actual, expected, strict=True)
    ):
        raise TimeoutProofError("timeout profile differs from the qualified settings")


def _check_present(
    fields: list[CborValue], proof: list[CborValue], settled: tuple[int, int, int]
) -> None:
    invocation, running, stop_post, active_exit, profile = proof
    unit_invocation, _ = _array(fields[TME2_UNIT_INDEX], 2, "unit")
    if _bytes(invocation, 16, "proof invocation") != _bytes(unit_invocation, 16, "unit invocation"):
        raise TimeoutProofError("timeout proof invocation differs from the bound unit")
    started, running_checked, running_state, running_result = _array(running, 4, "running proof")
    stop_checked, stop_state, control_pid, stop_service = _array(stop_post, 4, "stop-post proof")
    if running_state != "running" or stop_state != "stop-post":
        raise TimeoutProofError("timeout proof has the wrong manager state")
    _uint(running_result, 0, 0, "running result")
    _uint(control_pid, 1, (1 << 32) - 1, "stop-post control PID")
    if _service(stop_service, "stop-post service") != settled:
        raise TimeoutProofError("stop-post service differs from the settled service")
    _profile(profile)

    _, terminal_time, _ = _array(fields[TME2_TERMINAL_SNAPSHOT_INDEX], 3, "terminal snapshot")
    started = _uint(started, 1, MAX_U64, "running start time")
    running_checked = _uint(running_checked, 1, MAX_U64, "running check time")
    terminal_time = _uint(terminal_time, 1, MAX_U64, "terminal snapshot time")
    stop_checked = _uint(stop_checked, 1, MAX_U64, "stop-post check time")
    active_exit = _uint(active_exit, 1, MAX_U64, "active exit time")
    deadline = _uint(fields[TME2_WATCHDOG_DEADLINE_INDEX], 1, MAX_U64, "watchdog deadline")
    if not started <= running_checked <= terminal_time <= stop_checked:
        raise TimeoutProofError("timeout proof observations are out of order")
    if not started <= active_exit <= terminal_time:
        raise TimeoutProofError("active exit lies outside the running-to-terminal interval")
    if active_exit > MAX_U64 - WATCHDOG_GRACE_NS or active_exit + WATCHDOG_GRACE_NS < deadline:
        raise TimeoutProofError("active exit does not corroborate the watchdog deadline")
    if stop_checked - started >= STOP_TIMEOUT_NS:
        raise TimeoutProofError("stop-post could already have reached the stop timeout")


def check_timeout_proof(record: bytes) -> bool:
    """Recompute timeout proof presence and timing from encoded TME2.

    Return whether a valid released timeout proof was present. The full bundle
    verifier separately authenticates the seal, RQE1 readback and signed
    response commitments.
    """
    unsigned, digest = _array(_Cbor(record).read(), 2, "TME2")
    fields = _array(unsigned, 29, "unsigned TME2")
    _bytes(digest, 32, "TME2 digest")
    if fields[0] != "TME2":
        raise TimeoutProofError("wrong TME2 header")
    _uint(fields[1], 1, 1, "TME2 version")
    progress = _uint(fields[6], 0, 2, "attempt progress")
    service = fields[13]
    settled = None if service is None else _service(service, "settled service")
    proof = fields[28]
    if progress != 2 or settled is None or settled[0] != 3:
        if proof is not None:
            raise TimeoutProofError("timeout proof is present without a released timeout")
        return False
    _check_present(fields, _array(proof, 5, "released timeout proof"), settled)
    return True


def tme2_binding(record: bytes) -> tuple[bytes, int | None, bytes]:
    """Return the attempt identity, the settled service result and the wrapper digest."""
    unsigned, digest = _array(_Cbor(record).read(), 2, "TME2")
    fields = _array(unsigned, 29, "unsigned TME2")
    service = fields[13]
    result = None if service is None else _service(service, "settled service")[0]
    return _bytes(fields[2], 16, "TME2 attempt identity"), result, _bytes(digest, 32, "TME2 digest")

def tme2_cpu_snapshots(record: bytes) -> tuple[int, bytes, bytes]:
    """Read the cgroup inode and its baseline and terminal cpu.stat bytes."""
    unsigned, _ = _array(_Cbor(record).read(), 2, "TME2")
    fields = _array(unsigned, 29, "unsigned TME2")
    before, _, before_sources = _array(fields[10], 3, "baseline snapshot")
    after, _, after_sources = _array(fields[11], 3, "terminal snapshot")
    if before != after:
        raise TimeoutProofError("CPU snapshots identify different cgroups")
    _, inode = _array(after, 2, "cgroup identity")
    baseline = _array(before_sources, 4, "baseline sources")[3]
    terminal = _array(after_sources, 4, "terminal sources")[3]
    if not isinstance(baseline, bytes) or not isinstance(terminal, bytes):
        raise TimeoutProofError("cpu.stat sources are not byte strings")
    return _uint(inode, 1, MAX_U64, "cgroup inode"), baseline, terminal
