"""Independent encoder of one saved, signed Subject Export.

It is written from the published formats only and shares no code with the
Gateway or the checker. Regenerate with:

    uv run --no-project --with blake3 --with cryptography \
        python crates/pos-reference/tests/vectors/subject_export/generate.py
"""

import json
from pathlib import Path

from blake3 import blake3
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SEED = bytes([7]) * 32
EPOCH = 1
OWNER = b"piglor-gateway"
ROLE = 11


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | extra]) + value.to_bytes(size, "big")
    raise ValueError(value)


def cbor(value):
    """RFC 8949 deterministic CBOR of the types an export uses."""
    if value is None:
        return b"\xf6"
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if isinstance(value, int):
        return head(0, value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(map(cbor, value))
    pairs = sorted((cbor(key), cbor(item)) for key, item in value.items())
    pairs.sort(key=lambda pair: (len(pair[0]), pair[0]))
    return head(5, len(pairs)) + b"".join(key + item for key, item in pairs)


def digest(domain, data):
    return blake3(domain + data).digest()


def member_digest(data):
    return digest(b"PiglorOS.GatewayExportMember.v1\0", data)


def member_ref(class_code, source_key):
    return digest(b"PiglorOS.GatewayExportMemberRef.v1\0", cbor([class_code, source_key]))


def row(class_code, source_key, state, claim, evaluator, data, record_digest):
    return [
        class_code,
        source_key,
        member_ref(class_code, source_key),
        state,
        claim,
        0,
        None if data is None else member_digest(data),
        None if data is None else len(data),
        evaluator,
        record_digest,
    ]


EXPORT = bytes([0x51]) * 16
PRINCIPAL = bytes([0x01]) * 16
ACTOR = bytes([0x0A]) * 16
ROOT = bytes([0x21]) * 16
FORK = bytes([0x22]) * 16
FROZEN = bytes([0x23]) * 16
ENSEMBLE = bytes([0x30]) * 16
EPF1 = b"epf1-bytes"
TPS1 = b"tps1-bytes"
LICENCE = (
    b"Personal data exported at the request of its subject. "
    b"No licence to others is granted."
)


def event(position, text):
    return [0, bytes([position]) * 16, ACTOR, "note.created", text, blake3(text).digest(),
            position, None, None, 1, None, None, None]


root_member = cbor(["EXE2", 1, ROOT, ACTOR, None, None, 1, [event(1, b"hello")]])
fork_member = cbor(["EXE2", 1, FORK, ACTOR, ROOT, 1, 1, [[1, 1, 1]]])
present = cbor(["EXR1", 1, 1, bytes([0x61]) * 16, 1, ACTOR, bytes([0xA5]) * 32,
                b'{"w":1}', ["deterministic-local-v1", bytes([0x72]) * 32, 3]])
erased = cbor(["EXR1", 1, 2, bytes([0x62]) * 16, 2, ACTOR, None, None, None])
ensemble = cbor(["EXC1", 1, ENSEMBLE, ACTOR, None, None, 1, [[1, 1, 2]]])


def record(timeline, events, data, fork_seq, claim):
    """A ReproManifestV1, a map as its serde form writes it."""
    ints = list
    member = member_digest(data)
    inputs = cbor([timeline, events, member])
    closure = (
        (2).to_bytes(8, "big") + b"\x01" + member + b"\x03" + blake3(LICENCE).digest()
    )
    return cbor({
        "format_version": 1,
        "input_digest": ints(digest(b"PiglorOS.GatewayExportReplayInput.v1\0", inputs)),
        "execution_mode": "replay",
        "fork_cut_seq": fork_seq,
        "seed": 0,
        "resource_limit": max(events, 1),
        "network_enabled": False,
        "reproducibility_class": "recorded_replay",
        "execution_profile": "replay-v1",
        "execution_profile_digest": ints(bytes([0x71]) * 32),
        "trust_policy_snapshot_digest": ints(blake3(TPS1).digest()),
        "artifact_closure_digest": ints(
            digest(b"PiglorOS.RecordedReplayClosure.v1\0", closure)
        ),
        "evaluator_digest": ints(bytes([0x73]) * 32),
        "replay_claim": claim,
        "plugin_versions": {"world": "1.0.0"},
        "scenario_room_digest": ints(bytes([0x74]) * 32),
        "scheduler_digest": ints(bytes([0x75]) * 32),
        "budget_digest": ints(bytes([0x76]) * 32),
    })


root_record = record(ROOT, 1, root_member, None, "exact")
fork_record = record(FORK, 2, fork_member, 1, "exact_authoritative_with_redacted_views")


def record_digest(data):
    return digest(b"PiglorOS.ReproManifest.v1\0", data)


records = cbor([
    "EXP1", 1, EXPORT, [EPF1, TPS1, None, LICENCE],
    [
        [ROOT, 1, root_record, 0, bytes([0x41]) * 32],
        [FORK, 2, fork_record, 1, bytes([0x33]) * 32],
    ],
    [],
])

rows = [
    row(1, [ROOT], 0, 0, [0, 0, 1, 0, 0], root_member, record_digest(root_record)),
    row(1, [FORK], 1, 1, [0, 0, 1, 0, 1], fork_member, record_digest(fork_record)),
    row(1, [FROZEN], 3, 3, [0, 0, 1, 0, 11], None, None),
    row(2, [1, bytes([0x61]) * 16, 1], 0, 0, [4, 0, 2, 0, 0], present, None),
    row(2, [2, bytes([0x62]) * 16, 2], 2, 2, [4, 0, 2, 0, 1], erased, None),
    row(6, [ENSEMBLE], 0, 0, [5, 0, 1, 0, 0], ensemble, None),
    row(0, [EXPORT, 1], 0, 0, [4, 4, 0, 0, 0], records, None),
]
manifest = cbor([
    "EXM2", 1, EXPORT, PRINCIPAL, ACTOR, [1, 2, 6],
    [["deterministic-local-v1", bytes([0x72]) * 32, 3]],
    3, rows,
])

manifest_digest = digest(b"PiglorOS.GatewayExportManifest.v2\0", manifest)
message = (
    b"pigloros/role-signature/v1"
    + len(OWNER).to_bytes(4, "big") + OWNER + bytes([ROLE]) + EPOCH.to_bytes(8, "big")
    + b"PiglorOS.GatewayExportManifestSignature.v1\0" + manifest_digest
)
key = Ed25519PrivateKey.from_private_bytes(SEED)
public = key.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)

members = [manifest, root_member, fork_member, None, present, erased, ensemble, records]
corpus = {
    "trusted_key": f"cGlnbG9yLWdhdGV3YXk/{ROLE}/{EPOCH}={public.hex()}",
    "signature": {
        "algorithm": "ed25519",
        "owner": OWNER.decode(),
        "role": ROLE,
        "epoch": EPOCH,
        "public_key": public.hex(),
        "signature": key.sign(message).hex(),
    },
    "members": [None if data is None else data.hex() for data in members],
}
target = Path(__file__).with_name("saved_export.json")
target.write_text(json.dumps(corpus, indent=2) + "\n")
