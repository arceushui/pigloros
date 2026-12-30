"""Independent encoder of the RCF2 and SIV2 golden vectors.

Writes the `.hex` files beside this script from the accepted record layouts,
with its own deterministic-CBOR encoder. With `--check` it writes nothing and
fails when a file differs:

    python3 replicate_artifacts_v1.py [--check]
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[4] / "scripts"))

from generate_pmf1_golden_vectors import blake3  # noqa: E402


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for code, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | code]) + value.to_bytes(size, "big")
    raise ValueError(value)


def cbor(value):
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    return head(4, len(value)) + b"".join(cbor(item) for item in value)


def sealed(domain, fields):
    digest = blake3(domain.encode() + b"\0" + cbor(fields))
    return cbor([*fields, digest])


def b(byte, length=32):
    return bytes([byte]) * length


def node(tick, position, owner):
    return [tick, position, owner, 0, 7, b(9)]


def frontier(seeds, affected, owners, replicate):
    return sealed(
        "PiglorOS.RecomputationFrontier.v2",
        [
            "RCF2", 1, b(1, 16), b(2), b(3), b(4),
            seeds, affected, owners,
            5, 0, 0, [], 9, b(5), b(6), replicate,
        ],
    )


def invalid_artifact(artifact_class, producer, reason):
    return [artifact_class, 7, b(11), producer, 0, reason]


def invalidation():
    return sealed(
        "PiglorOS.SuffixInvalidation.v2",
        [
            "SIV2", 1, b(1, 16), b(2), b(3, 16), 0, 1, b(4),
            node(5, 0, "agent-a"), node(9, 0, "agent-b"),
            [
                invalid_artifact("event", node(5, 0, "agent-a"), 5),
                invalid_artifact("event", node(6, 1, "agent-b"), 0),
            ],
            [b(5)], [b(7)], [b(8)],
            0, [b(12, 16), 3, 5], b(13),
        ],
    )


def main(argv):
    vectors = {
        # A zero-Intervention control of a suffix with no Driver step.
        "rcf2-control-v1": frontier([], [], [], b(14)),
        # An Intervention plan with no replicate input.
        "rcf2-intervention-v1": frontier(
            [node(5, 0, "agent-a")],
            [node(5, 0, "agent-a"), node(6, 1, "agent-b")],
            [["agent-a", 5, 0, 0, [b(1)]]],
            None,
        ),
        "siv2-v1": invalidation(),
    }
    stale = []
    for name, encoded in vectors.items():
        path = Path(__file__).with_name(f"{name}.hex")
        text = encoded.hex() + "\n"
        if "--check" not in argv:
            path.write_text(text, encoding="ascii")
        elif path.read_text(encoding="ascii") != text:
            stale.append(path.name)
    if stale:
        sys.exit(f"stale golden vectors: {', '.join(stale)}")


if __name__ == "__main__":
    main(sys.argv[1:])
