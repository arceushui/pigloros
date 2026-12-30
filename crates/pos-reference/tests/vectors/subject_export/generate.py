"""Independent encoder of saved, signed Subject Exports.

It is written from the published formats only and shares no code with the
Gateway or the checker. `saved_export.json` holds one export that passes and,
under `cases`, one variant for each rule, each correct apart from that rule.
Regenerate with:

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
MIB = 1024 * 1024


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
    return raw_map(sorted_pairs(value))


def sorted_pairs(value):
    pairs = [(cbor(key), cbor(item)) for key, item in value.items()]
    return sorted(pairs, key=lambda pair: (len(pair[0]), pair[0]))


def raw_map(pairs):
    return head(5, len(pairs)) + b"".join(key + item for key, item in pairs)


def digest(domain, data):
    return blake3(domain + data).digest()


def member_digest(data):
    return digest(b"PiglorOS.GatewayExportMember.v1\0", data)


def member_ref(class_code, source_key):
    return digest(b"PiglorOS.GatewayExportMemberRef.v1\0", cbor([class_code, source_key]))


def record_digest(data):
    return digest(b"PiglorOS.ReproManifest.v1\0", data)


EXPORT = bytes([0x51]) * 16
PRINCIPAL = bytes([0x01]) * 16
ACTOR = bytes([0x0A]) * 16
ROOT = bytes([0x21]) * 16
FORK = bytes([0x22]) * 16
FROZEN = bytes([0x23]) * 16
ABSENT = bytes([0x2F]) * 16
ENSEMBLE = bytes([0x30]) * 16
REVISION = bytes([0x61]) * 16
OPTION = bytes([0x62]) * 16
TPS1 = b"tps1-bytes"
LICENCE = (
    b"Personal data exported at the request of its subject. "
    b"No licence to others is granted."
)
REDACTED = "exact_authoritative_with_redacted_views"


def profile(edit=None):
    """The bytes, embedded digest and budgets of an EPF1."""
    fields = [
        "EPF1", 1, "replay-v1", "1.0.0", [0, 1], ["any"], ["ieee754"], ["world"],
        "event", ["events-v1"], ["wasm"], [False, []], [1, 2, 3, 4, 5, 6, 7, 8],
        [], ["1.0.0", "1.0.0"], None,
    ]
    if edit:
        edit(fields)
    embedded = digest(b"PiglorOS.ExecutionProfile.v1\0", cbor(fields))
    return cbor(fields + [embedded]), embedded, fields[12]


def event(position, text):
    return [0, bytes([position]) * 16, ACTOR, "note.created", text, blake3(text).digest(),
            position, None, None, 1, None, None, None]


ROOT_EXE2 = ["EXE2", 1, ROOT, ACTOR, None, None, 1, [event(1, b"hello")]]
FORK_EXE2 = ["EXE2", 1, FORK, ACTOR, ROOT, 1, 1, [[1, 1, 1]]]
PRESENT = cbor(["EXR1", 1, 1, REVISION, 1, ACTOR, bytes([0xA5]) * 32,
                b'{"w":1}', ["deterministic-local-v1", bytes([0x72]) * 32, 3]])
ERASED = cbor(["EXR1", 1, 2, OPTION, 2, ACTOR, None, None, None])
CORRECTIONS = cbor(["EXC1", 1, ENSEMBLE, ACTOR, None, None, 1, [[1, 1, 2]]])


def row(class_code, source_key, state, claim, evaluator, data, record=None):
    return {"class": class_code, "key": source_key, "state": state, "claim": claim,
            "evaluator": evaluator, "data": data, "record": record}


def events_row(timeline, state, claim, rule, data, record=None):
    return row(1, [timeline], state, claim, [0, 0, 1, 0, rule], data, record)


def base_rows(root_member, fork_member):
    return [
        events_row(ROOT, 0, 0, 0, root_member, "root"),
        events_row(FORK, 1, 1, 1, fork_member, "fork"),
        events_row(FROZEN, 3, 3, 11, None),
        row(2, [1, REVISION, 1], 0, 0, [4, 0, 2, 0, 0], PRESENT),
        row(2, [2, OPTION, 2], 2, 2, [4, 0, 2, 0, 1], ERASED),
        row(6, [ENSEMBLE], 0, 0, [5, 0, 1, 0, 0], CORRECTIONS),
    ]


def fields_of(timeline, count, data, fork_seq, claim, epf1, licence):
    """A ReproManifestV1, a map as its serde form writes it."""
    ints = list
    member = member_digest(data)
    closure = (
        (2).to_bytes(8, "big") + b"\x01" + member + b"\x03" + blake3(licence).digest()
    )
    _, profile_digest, budgets = epf1
    return {
        "format_version": 1,
        "input_digest": ints(digest(b"PiglorOS.GatewayExportReplayInput.v1\0",
                                    cbor([timeline, count, member]))),
        "execution_mode": "replay",
        "fork_cut_seq": fork_seq,
        "seed": 0,
        "resource_limit": max(count, 1),
        "network_enabled": False,
        "reproducibility_class": "recorded_replay",
        "execution_profile": "replay-v1",
        "execution_profile_digest": ints(profile_digest),
        "trust_policy_snapshot_digest": ints(blake3(TPS1).digest()),
        "artifact_closure_digest": ints(
            digest(b"PiglorOS.RecordedReplayClosure.v1\0", closure)
        ),
        "evaluator_digest": ints(bytes([0x73]) * 32),
        "replay_claim": claim,
        "plugin_versions": {"world": "1.0.0", "a-longer-name": "2.0.0"},
        "scenario_room_digest": ints(
            digest(b"PiglorOS.ReproManifest.NoScenarioRoom.v1\0", b"")
        ),
        "scheduler_digest": ints(digest(b"PiglorOS.ReproManifest.NoScheduler.v1\0", b"")),
        "budget_digest": ints(
            digest(b"PiglorOS.ExecutionProfile.BudgetDigest.v1\0", cbor(budgets))
        ),
    }


def build(
    *,
    include=(1, 2, 6),
    bindings=None,
    claim=None,
    epf1=None,
    licence=LICENCE,
    root_exe2=None,
    fork_exe2=None,
    counts=(1, 2),
    disclosures=(0, 1),
    claims=("exact", REDACTED),
    records=None,
    encode=None,
    shared=True,
    entries=None,
    skipped=(),
    rows=None,
    sealed=True,
):
    """One export: its members, with the manifest first."""
    epf1 = epf1 or profile()
    root_exe2 = root_exe2 or ROOT_EXE2
    fork_exe2 = fork_exe2 or FORK_EXE2
    root_member = cbor(root_exe2)
    fork_member = cbor(fork_exe2)
    # A Fork point that is not a number is the member's own fault.
    points = [
        exe2[5] if len(exe2) > 5 and not isinstance(exe2[5], str) else 1
        for exe2 in (root_exe2, fork_exe2)
    ]
    fields = {
        "root": fields_of(ROOT, counts[0], root_member, points[0], claims[0], epf1, licence),
        "fork": fields_of(FORK, counts[1], fork_member, points[1], claims[1], epf1, licence),
    }
    for name, edit in (records or {}).items():
        edit(fields[name])
    encoded = {name: cbor(value) for name, value in fields.items()}
    for name, rewrite in (encode or {}).items():
        encoded[name] = rewrite(fields[name])
    listed = [
        [ROOT, counts[0], encoded["root"], disclosures[0], bytes([0x41]) * 32],
        [FORK, counts[1], encoded["fork"], disclosures[1], bytes([0x33]) * 32],
    ]
    table = base_rows(root_member, fork_member)
    if rows:
        replaced = rows(table)
        table = table if replaced is None else replaced
    if entries is not None:
        listed = entries(listed)
    if sealed:
        inputs = [epf1[0], TPS1, None, licence] if shared else None
        replay = cbor(["EXP1", 1, EXPORT, inputs, listed, list(skipped)])
        table.append(row(0, [EXPORT, 1], 0, 0, [4, 4, 0, 0, 0], replay))
    members = [None]
    encoded_rows = []
    for item in table:
        data = item["data"]
        record = item["record"]
        members.append(None if item.get("unsaved") else data)
        encoded_rows.append([
            item["class"],
            item["key"],
            member_ref(item["class"], item["key"]),
            item["state"],
            item["claim"],
            0,
            None if data is None else member_digest(data),
            item.get("size", None if data is None else len(data)),
            item["evaluator"],
            None if record is None else record_digest(encoded[record]),
        ])
    if claim is None:
        claim = max((item["claim"] for item in table), default=0)
    if bindings is None:
        bindings = [["deterministic-local-v1", bytes([0x72]) * 32, 3]]
    members[0] = cbor([
        "EXM2", 1, EXPORT, PRINCIPAL, ACTOR, list(include), bindings, claim, encoded_rows,
    ])
    return members


key = Ed25519PrivateKey.from_private_bytes(SEED)
public = key.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)


def signature_of(manifest):
    message = (
        b"pigloros/role-signature/v1"
        + len(OWNER).to_bytes(4, "big") + OWNER + bytes([ROLE]) + EPOCH.to_bytes(8, "big")
        + b"PiglorOS.GatewayExportManifestSignature.v1\0"
        + digest(b"PiglorOS.GatewayExportManifest.v2\0", manifest)
    )
    return {
        "algorithm": "ed25519",
        "owner": OWNER.decode(),
        "role": ROLE,
        "epoch": EPOCH,
        "public_key": public.hex(),
        "signature": key.sign(message).hex(),
    }


def key_line(public_key):
    return f"cGlnbG9yLWdhdGV3YXk/{ROLE}/{EPOCH}={public_key.hex()}"


blobs = []


def blob(data):
    if data is None:
        return None
    text = data.hex()
    if text not in blobs:
        blobs.append(text)
    return blobs.index(text)


cases = []


def case(name, error, members=None, **extra):
    members = members or build()
    item = {"name": name, "error": error, "members": [blob(data) for data in members]}
    if "signature_text" not in extra:
        item["signature"] = signature_of(members[0])
    item.update(extra)
    cases.append(item)


def passes(name, **changes):
    case(name, None, build(**changes))


def bad_manifest(name, **changes):
    case(name, "Manifest", build(**changes))


def bad_records(name, **changes):
    case(name, "ReplayRecords", build(**changes))


def change(index, **values):
    """Change one row of the table."""
    def edit(table):
        table[index].update(values)
    return edit


def set_field(name, field, value):
    def edit(fields):
        fields[field] = value
    return {name: edit}


def bindings_of(epochs, profile_id="m"):
    return [[profile_id, bytes([0x72]) * 32, epoch] for epoch in epochs]


# The signature file.
signed = signature_of(build()[0])
for name, error, edit in [
    ("no public key", "SignatureFile", {"public_key": None}),
    ("another public key", "SignatureKey", {"public_key": bytes(32).hex()}),
    ("uppercase public key", "SignatureKey", {"public_key": public.hex().upper()}),
    ("uppercase signature", "SignatureFile", {"signature": signed["signature"].upper()}),
    ("unknown field", "SignatureFile", {"note": "x"}),
]:
    changed = {field: value for field, value in (signed | edit).items() if value is not None}
    case(f"signature: {name}", error, signature=changed)
case("signature: repeated field", "SignatureFile",
     signature_text=json.dumps(signed)[:-1] + ', "role": 11}')
WEAK = bytes([1]) + bytes(31)
case("signature: small-order key", "SignatureInvalid", trusted_key=key_line(WEAK),
     signature=signed | {"public_key": WEAK.hex(), "signature": (WEAK + bytes(32)).hex()})

# The manifest header.
bad_manifest("include: empty", include=[], rows=lambda table: [], sealed=False)
bad_manifest("include: unknown code", include=[1, 2, 3, 6])
bad_manifest("include: repeated code", include=[1, 1, 2, 6])
bad_manifest("include: unordered codes", include=[2, 1, 6])
bad_manifest("include: a row of another class", include=[1, 2])
bad_manifest("include: Replay records without Events", include=[2],
             rows=lambda table: table[3:5], entries=lambda listed: [], shared=False)
passes("bindings: 64", bindings=bindings_of(range(1, 65)))
bad_manifest("bindings: 65", bindings=bindings_of(range(1, 66)))
bad_manifest("bindings: epoch 0", bindings=bindings_of([0, 1]))
bad_manifest("bindings: repeated epoch", bindings=bindings_of([2, 2]))
bad_manifest("bindings: unordered epochs", bindings=bindings_of([3, 2]))
bad_manifest("claim above the weakest row", claim=4)
passes("bindings: a 64-byte profile ID", bindings=bindings_of([1], "a-0" + "z" * 61))
for name, profile_id in [
    ("empty", ""),
    ("65-byte", "m" * 65),
    ("upper-case", "M"),
    ("underscored", "m_1"),
]:
    bad_manifest(f"bindings: {name} profile ID", bindings=bindings_of([1], profile_id))


# Rows.
def swap(first, second):
    def edit(table):
        table[first], table[second] = table[second], table[first]
    return edit


def insert(index, item):
    def edit(table):
        table.insert(index, item)
    return edit


bad_manifest("rows: Timelines unordered", rows=swap(0, 1))
bad_manifest("rows: revisions unordered", rows=swap(3, 4))
bad_manifest("rows: a Timeline twice", rows=insert(3, events_row(FROZEN, 3, 3, 11, None)))
bad_manifest("rows: two ensembles",
             rows=insert(6, row(6, [bytes([0x31]) * 16], 3, 3, [5, 0, 1, 0, 11], None)))
for name, source_key in [
    ("a map", [{0: FROZEN}]),
    ("not an array", FROZEN),
    ("a short ID", [FROZEN[:15]]),
    ("two items", [FROZEN, 1]),
]:
    bad_manifest(f"source key: {name}", rows=change(2, key=source_key))
for name, source_key in [
    ("revision kind 0", [0, REVISION, 1]),
    ("revision kind 3", [3, REVISION, 1]),
    ("revision 0", [1, REVISION, 0]),
    ("revision without number", [1, REVISION]),
]:
    bad_manifest(f"source key: {name}", rows=change(3, key=source_key))
bad_manifest("a size over 8 MiB", rows=change(3, size=8 * MIB + 1, unsaved=True))
passes("a size of 8 MiB, not saved", rows=change(3, size=8 * MIB, unsaved=True))
passes("a hidden Timeline", rows=change(2, evaluator=[0, 0, 1, 0, 9]))
for rule in (11, 9):
    passes(f"an ensemble without bytes, rule {rule}",
           rows=change(5, state=3, claim=3, evaluator=[5, 0, 1, 0, rule], data=None))


# Skipped Timelines. The Fork has no record unless a case keeps one.
def unrecorded(table):
    table[1]["record"] = None


def only_root(listed):
    return listed[:1]


def skips(*items, **changes):
    return {"skipped": items, "entries": only_root, "rows": unrecorded} | changes


for reason in (1, 2):
    passes(f"skipped: reason {reason}", **skips([FORK, reason]))
for name, items in [
    ("reason 0", [[FORK, 0]]),
    ("reason 3", [[FORK, 3]]),
    ("repeated", [[FORK, 1], [FORK, 1]]),
    ("a recorded Timeline", [[ROOT, 1]]),
    ("a frozen Timeline", [[FROZEN, 1]]),
    ("an absent Timeline", [[ABSENT, 1]]),
    ("the ensemble", [[ENSEMBLE, 1]]),
]:
    bad_records(f"skipped: {name}", **skips(*items))
bad_records("skipped: a hidden Timeline", skipped=[[FROZEN, 1]],
            rows=change(2, evaluator=[0, 0, 1, 0, 9]))


def unrecorded_both(table):
    table[0]["record"] = None
    table[1]["record"] = None


passes("skipped: two", skipped=[[ROOT, 1], [FORK, 2]], entries=lambda listed: [],
       rows=unrecorded_both)
bad_records("skipped: unordered", skipped=[[FORK, 1], [ROOT, 1]], entries=lambda listed: [],
            rows=unrecorded_both)
bad_records("skipped: without shared inputs", skipped=[[FORK, 1]], shared=False,
            entries=lambda listed: [], rows=unrecorded_both)
bad_records("entries: unordered", entries=lambda listed: listed[::-1])

# The shared inputs.
bad_records("licence: empty", licence=b"")
for name, index, value in [
    ("magic", 0, "EPF2"),
    ("version", 1, 2),
    ("another profile", 2, "local-v1"),
]:
    bad_records(f"EPF1: {name}",
                epf1=profile(lambda fields: fields.__setitem__(index, value)))
bad_records("EPF1: a field missing", epf1=profile(lambda fields: fields.pop(3)))
encoded, embedded, budgets = profile()
bad_records("EPF1: another embedded digest",
            epf1=(encoded[:-1] + bytes([encoded[-1] ^ 1]), embedded, budgets))
bad_records("EPF1: not a profile", epf1=(cbor("replay-v1"), embedded, budgets))
bad_records("EPF1: trailing byte", epf1=(encoded + b"\0", embedded, budgets))

# The records.
for name, field, value in [
    ("format version", "format_version", 2),
    ("input digest", "input_digest", [1] * 32),
    ("execution mode", "execution_mode", "local"),
    ("seed", "seed", 1),
    ("resource limit", "resource_limit", 2),
    ("network", "network_enabled", True),
    ("class", "reproducibility_class", "bit_exact"),
    ("profile", "execution_profile", "local-v1"),
    ("profile digest", "execution_profile_digest", [1] * 32),
    ("policy digest", "trust_policy_snapshot_digest", [1] * 32),
    ("closure digest", "artifact_closure_digest", [1] * 32),
    ("short evaluator digest", "evaluator_digest", [1] * 31),
    ("plugin version not text", "plugin_versions", {"world": 1}),
    ("room digest", "scenario_room_digest", [1] * 32),
    ("scheduler digest", "scheduler_digest", [1] * 32),
    ("budget digest", "budget_digest", [1] * 32),
    ("unknown field", "extra", 1),
]:
    bad_records(f"record: {name}", records=set_field("root", field, value))
bad_records("record: a Fork point on a root", records=set_field("root", "fork_cut_seq", 0))
bad_records("record: another Fork point", records=set_field("fork", "fork_cut_seq", 2))
bad_records("record: field missing", records={"root": lambda fields: fields.pop("seed")})
bad_records("record: plain claim on a commitment", disclosures=(1, 1))
bad_records("record: redacted claim on a plain result", claims=(REDACTED, REDACTED))
bad_records("record: plain result of a redacted member", disclosures=(0, 0),
            claims=("exact", "exact"))
passes("record: commitment for a member without withheld rows", disclosures=(1, 1),
       claims=(REDACTED, REDACTED))
EMPTY_EXE2 = ["EXE2", 1, ROOT, ACTOR, None, None, 0, []]
passes("record: no Events", root_exe2=EMPTY_EXE2, counts=(0, 2))
bad_records("record: no limit for no Events", root_exe2=EMPTY_EXE2, counts=(0, 2),
            records=set_field("root", "resource_limit", 0))


def plugins(count, width=4):
    return set_field("root", "plugin_versions",
                     {f"{index:0{width}}": "1" for index in range(count)})


passes("record: 256 plugin versions", records=plugins(256))
bad_records("record: 257 plugin versions", records=plugins(257))


def sized(length):
    """A root record of exactly `length` bytes, by one long plugin name."""
    def rewrite(width):
        def encode(fields):
            return cbor(fields | {"plugin_versions": {"n" * width: "1"}})
        return encode
    probe = fields_of(ROOT, 1, cbor(ROOT_EXE2), None, "exact", profile(), LICENCE)
    width = 1000 + length - len(rewrite(1000)(probe))
    assert len(rewrite(width)(probe)) == length
    return {"root": rewrite(width)}


passes("record: 16 KiB", encode=sized(16 * 1024))
bad_records("record: over 16 KiB", encode=sized(16 * 1024 + 1))


def unsorted(fields):
    return raw_map(sorted_pairs(fields)[::-1])


def repeated(fields):
    pairs = sorted_pairs(fields)
    return raw_map(pairs[:1] + pairs)


def long_integer(fields):
    version = cbor("format_version")
    return cbor(fields).replace(version + b"\x01", version + b"\x18\x01")


for name, rewrite in [
    ("unsorted keys", unsorted),
    ("repeated key", repeated),
    ("long integer", long_integer),
    ("trailing byte", lambda fields: cbor(fields) + b"\0"),
]:
    bad_records(f"record: {name}", encode={"root": rewrite})


# The `events` member a record takes its Fork point from.
def exe2(index, value):
    fields = list(FORK_EXE2)
    fields[index] = value
    return fields


bad_records("member: another magic", fork_exe2=exe2(0, "EXE1"))
bad_records("member: another Timeline", fork_exe2=exe2(2, ABSENT))
bad_records("member: Fork point not a number", fork_exe2=exe2(5, "1"))
bad_records("member: a field missing", fork_exe2=FORK_EXE2[:7])
passes("member: the Fork not saved", rows=change(1, unsaved=True))
bad_records("member: parent without a Fork point", fork_exe2=exe2(5, None))
bad_records("member: Fork point without a parent", fork_exe2=exe2(4, None))
bad_records("member: a short parent ID", fork_exe2=exe2(4, ROOT[:15]))
bad_records("member: head is not the row count", fork_exe2=exe2(6, 2), counts=(1, 3))
bad_records("member: more Events than the history", counts=(1, 3))
bad_records("member: fewer Events than the history", counts=(1, 1))


# Plain results of a Fork. A withheld row is [1, local sequence, reason].
def kept(position):
    return event(position, b"kept")


def withheld(position):
    return [1, position, 1]


def member(timeline, parent, fork_seq, events):
    return ["EXE2", 1, timeline, ACTOR, parent, fork_seq, len(events), events]


def plain_fork(
    *, root=None, grand=None, parent=ROOT, fork_seq=1, rows=None,
    inherits_withheld=False, **changes
):
    """An export whose Fork publishes a plain result.

    The record of a `root` that has or inherits withheld rows is a commitment;
    a row is marked only for its own. With `grand`, the frozen row becomes a
    readable Timeline holding it.
    """
    root = root or member(ROOT, None, None, [kept(1)])
    own_withheld = any(item[0] == 1 for item in root[7])
    redacted = inherits_withheld or own_withheld
    marked = {"state": 1, "claim": 1, "evaluator": [0, 0, 1, 0, 1]}

    def table(items):
        items[1].update(state=0, claim=0, evaluator=[0, 0, 1, 0, 0])
        if own_withheld:
            items[0].update(marked)
        if grand:
            items[2].update(state=0, claim=0, evaluator=[0, 0, 1, 0, 0], data=cbor(grand))
            if any(item[0] == 1 for item in grand[7]):
                items[2].update(marked)
        if rows:
            rows(items)

    inherited = (root[5] or 0) + root[6]
    return {
        "root_exe2": root,
        "fork_exe2": member(FORK, parent, fork_seq, [kept(1)]),
        "rows": table,
        "counts": (inherited, fork_seq + 1),
        "disclosures": (int(redacted), 0),
        "claims": (REDACTED if redacted else "exact", "exact"),
    } | changes


passes("plain: a Fork", **plain_fork())
passes("plain: a withheld row after the Fork point",
       **plain_fork(root=member(ROOT, None, None, [kept(1), withheld(2)])))
bad_records("plain: an inherited withheld row",
            **plain_fork(root=member(ROOT, None, None, [withheld(1)])))
bad_records("plain: a parent that is not listed", **plain_fork(parent=ABSENT))
bad_records("plain: its own parent", **plain_fork(parent=FORK))
passes("plain: parent without bytes", **plain_fork(parent=FROZEN))
passes("plain: parent not saved", **plain_fork(rows=change(0, unsaved=True)))

# The root forks the Timeline of the frozen row, so its rows start after it.
MIDDLE = member(ROOT, FROZEN, 1, [withheld(1)])
CLEAN = member(FROZEN, None, None, [kept(1)])
passes("plain: a parent's withheld row after the Fork point",
       **plain_fork(root=MIDDLE, grand=CLEAN, fork_seq=1))
bad_records("plain: a parent's withheld row at the Fork point",
            **plain_fork(root=MIDDLE, grand=CLEAN, fork_seq=2))
FORKED = member(ROOT, FROZEN, 2, [kept(1)])
TAIL = member(FROZEN, None, None, [kept(1), withheld(2)])
passes("plain: a grandparent's withheld row after the Fork point",
       **plain_fork(root=FORKED, grand=TAIL, fork_seq=1,
                    inherits_withheld=True))
bad_records("plain: a grandparent's withheld row at the Fork point",
            **plain_fork(root=FORKED, grand=TAIL, fork_seq=2,
                         inherits_withheld=True))
bad_records("plain: an ancestor that is not an EXE2",
            **plain_fork(root=FORKED, grand=["EXE1"] + CLEAN[1:]))

base = build()
corpus = {
    "trusted_key": key_line(public),
    "signature": signature_of(base[0]),
    "members": [None if data is None else data.hex() for data in base],
    "cases": cases,
    "blobs": blobs,
}
target = Path(__file__).with_name("saved_export.json")
target.write_text(json.dumps(corpus, separators=(",", ":")) + "\n")
print(len(cases), "cases,", target.stat().st_size, "bytes")
