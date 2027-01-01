"""Independent encoder of saved, signed Subject Exports.

It is written from the published formats only and shares no code with the
Gateway or the checker. `saved_export.json` holds one volume that passes,
under `cases` one variant for each rule of a volume, each correct apart from
that rule, and under `series` the saved volumes of each series rule.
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


def timeline_digest(parts):
    """The digest of a Timeline over the member digests of all its parts."""
    digests = [member_digest(data) for data in parts]
    return digest(b"PiglorOS.GatewayExportTimeline.v1\0", cbor(digests))


def record_digest(data):
    return digest(b"PiglorOS.ReproManifest.v1\0", data)


EXPORT = bytes([0x51]) * 16
PRINCIPAL = bytes([0x01]) * 16
ACTOR = bytes([0x0A]) * 16
ROOT = bytes([0x21]) * 16
FORK = bytes([0x22]) * 16
FROZEN = bytes([0x23]) * 16
ABSENT = bytes([0x2F]) * 16
EARLY = bytes([0x20]) * 16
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


def withheld(position):
    return [1, position, 1]


def part(timeline, events, *, parent=None, fork_seq=None, head=None, first=1,
         owner=ACTOR):
    """One EXE3 part; without `head` it is the whole Timeline."""
    head = first - 1 + len(events) if head is None else head
    return ["EXE3", 1, timeline, owner, parent, fork_seq, head, first, events]


ROOT_EXE3 = part(ROOT, [event(1, b"hello")])
FORK_EXE3 = part(FORK, [withheld(1)], parent=ROOT, fork_seq=1)
PRESENT = cbor(["EXR1", 1, 1, REVISION, 1, ACTOR, bytes([0xA5]) * 32,
                b'{"w":1}', ["deterministic-local-v1", bytes([0x72]) * 32, 3]])
ERASED = cbor(["EXR1", 1, 2, OPTION, 2, ACTOR, None, None, None])
CORRECTIONS = cbor(["EXC2", 1, ENSEMBLE, ACTOR, None, None, 1, 1, [[1, 1, 2]]])


def row(class_code, source_key, state, claim, evaluator, data, record=None):
    return {"class": class_code, "key": source_key, "state": state, "claim": claim,
            "evaluator": evaluator, "data": data, "record": record}


def events_row(timeline, state, claim, rule, data, record=None, first=1):
    return row(1, [timeline, first], state, claim, [0, 0, 1, 0, rule], data, record)


def readable_row(data, timeline, first=1, record=None):
    return events_row(timeline, 0, 0, 0, data, record, first)


def redacted_row(data, timeline, first=1, record=None):
    return events_row(timeline, 1, 1, 1, data, record, first)


def frozen_row(timeline, first=1):
    return events_row(timeline, 3, 3, 11, None, first=first)


def part_row(member, record=None):
    """The row of an EXE3 part, redacted when a row of it is withheld."""
    make = redacted_row if any(item[0] == 1 for item in member[8]) else readable_row
    return make(cbor(member), member[2], member[7], record)


def first_of(member):
    """The first sequence a part states, 1 for one that states none."""
    return member[7] if len(member) > 7 and isinstance(member[7], int) else 1


def base_rows(root_parts, fork_parts):
    return [
        *[readable_row(cbor(item), ROOT, first_of(item), "root") for item in root_parts],
        *[redacted_row(cbor(item), FORK, first_of(item), "fork") for item in fork_parts],
        frozen_row(FROZEN),
        row(2, [1, REVISION, 1], 0, 0, [4, 0, 2, 0, 0], PRESENT),
        row(2, [2, OPTION, 2], 2, 2, [4, 0, 2, 0, 1], ERASED),
        row(6, [ENSEMBLE, 1], 0, 0, [5, 0, 1, 0, 0], CORRECTIONS),
    ]


def fields_of(timeline, count, parts, fork_seq, claim, epf1, licence):
    """A ReproManifestV1, a map as its serde form writes it."""
    ints = list
    member = timeline_digest(parts)
    closure = (
        (2).to_bytes(8, "big") + b"\x01" + member + b"\x03" + blake3(licence).digest()
    )
    _, profile_digest, budgets = epf1
    return {
        "format_version": 1,
        "input_digest": ints(digest(b"PiglorOS.GatewayExportReplayInput.v2\0",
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


def manifest_of(table, *, export_id=EXPORT, include=(1, 2, 6), bindings=None, claim=None,
                volume=1, series_id=..., previous=None, start=None, next_at=None,
                principal=PRINCIPAL, actor=ACTOR, records=None):
    """The member files and EXM3 bytes of a table of rows."""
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
            None if record is None else record_digest(records[record]),
        ])
    if claim is None:
        claim = max((item["claim"] for item in table), default=0)
    if bindings is None:
        bindings = [["deterministic-local-v1", bytes([0x72]) * 32, 3]]
    members[0] = cbor([
        "EXM3", 1, export_id, principal, actor, list(include), bindings,
        export_id if series_id is ... else series_id, volume, previous, start,
        next_at, claim, encoded_rows,
    ])
    return members


def records_row(replay, export_id=EXPORT):
    return row(0, [export_id, 1], 0, 0, [4, 4, 0, 0, 0], replay)


def listed(member):
    return member if isinstance(member[0], list) else [member]


def build(
    *,
    include=(1, 2, 6),
    bindings=None,
    claim=None,
    epf1=None,
    licence=LICENCE,
    root_exe3=None,
    fork_exe3=None,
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
    **series,
):
    """One volume: its members, with the manifest first.

    `root_exe3` and `fork_exe3` are one part or a list of parts.
    """
    epf1 = epf1 or profile()
    root_parts = listed(root_exe3 or ROOT_EXE3)
    fork_parts = listed(fork_exe3 or FORK_EXE3)
    root_members = [cbor(item) for item in root_parts]
    fork_members = [cbor(item) for item in fork_parts]
    # A Fork point that is not a number is the member's own fault.
    points = [
        parts[0][5] if len(parts[0]) > 5 and not isinstance(parts[0][5], str) else 1
        for parts in (root_parts, fork_parts)
    ]
    fields = {
        "root": fields_of(ROOT, counts[0], root_members, points[0], claims[0], epf1,
                          licence),
        "fork": fields_of(FORK, counts[1], fork_members, points[1], claims[1], epf1,
                          licence),
    }
    for name, edit in (records or {}).items():
        edit(fields[name])
    encoded = {name: cbor(value) for name, value in fields.items()}
    for name, rewrite in (encode or {}).items():
        encoded[name] = rewrite(fields[name])
    entry_list = [
        [ROOT, counts[0], encoded["root"], disclosures[0], bytes([0x41]) * 32],
        [FORK, counts[1], encoded["fork"], disclosures[1], bytes([0x33]) * 32],
    ]
    table = base_rows(root_parts, fork_parts)
    if rows:
        replaced = rows(table)
        table = table if replaced is None else replaced
    if entries is not None:
        entry_list = entries(entry_list)
    if sealed:
        inputs = [epf1[0], TPS1, None, licence] if shared else None
        replay = cbor(["EXP1", 1, EXPORT, inputs, entry_list, list(skipped)])
        table.append(records_row(replay))
    return manifest_of(table, include=include, bindings=bindings, claim=claim,
                       records=encoded, **series)


SEEDS = {EPOCH: SEED, 2: bytes([9]) * 32}


def signer(epoch):
    key = Ed25519PrivateKey.from_private_bytes(SEEDS[epoch])
    public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return key, public_key


public = signer(EPOCH)[1]


def signature_of(manifest, epoch=EPOCH):
    key, public_key = signer(epoch)
    message = (
        b"pigloros/role-signature/v1"
        + len(OWNER).to_bytes(4, "big") + OWNER + bytes([ROLE]) + epoch.to_bytes(8, "big")
        + b"PiglorOS.GatewayExportManifestSignature.v1\0"
        + digest(b"PiglorOS.GatewayExportManifest.v3\0", manifest)
    )
    return {
        "algorithm": "ed25519",
        "owner": OWNER.decode(),
        "role": ROLE,
        "epoch": epoch,
        "public_key": public_key.hex(),
        "signature": key.sign(message).hex(),
    }


def key_line(public_key, epoch=EPOCH):
    return f"cGlnbG9yLWdhdGV3YXk/{ROLE}/{epoch}={public_key.hex()}"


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
             rows=insert(6, row(6, [bytes([0x31]) * 16, 1], 3, 3, [5, 0, 1, 0, 11],
                                None)))
for name, source_key in [
    ("a map", [{0: FROZEN}]),
    ("not an array", FROZEN),
    ("a short ID", [FROZEN[:15], 1]),
    ("one item", [FROZEN]),
    ("three items", [FROZEN, 1, 1]),
    ("first row 0", [FROZEN, 0]),
    ("first row not a number", [FROZEN, "1"]),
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
EMPTY_EXE3 = part(ROOT, [])
passes("record: no Events", root_exe3=EMPTY_EXE3, counts=(0, 2))
bad_records("record: no limit for no Events", root_exe3=EMPTY_EXE3, counts=(0, 2),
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
    probe = fields_of(ROOT, 1, [cbor(ROOT_EXE3)], None, "exact", profile(), LICENCE)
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


# The parts themselves.
def exe3(index, value):
    fields = list(FORK_EXE3)
    fields[index] = value
    return fields


def bad_part(name, index=2, **changes):
    case(name, f"TimelinePart({index})", build(**changes))


for name, field, value in [
    ("another magic", 0, "EXE2"),
    ("another version", 1, 2),
    ("another Timeline", 2, ABSENT),
    ("an owner that is not an ID", 3, "actor"),
    ("parent without a Fork point", 5, None),
    ("Fork point without a parent", 4, None),
    ("a short parent ID", 4, ROOT[:15]),
    ("Fork point not a number", 5, "1"),
    ("head is not a number", 6, "1"),
    ("head past the rows", 6, 2),
    ("rows that are not an array", 8, 1),
    ("a row that is not an array", 8, [1]),
    ("a row without a tag", 8, [[]]),
    ("a row of another tag", 8, [[2, bytes(16), ACTOR, "a", b"", 1]]),
    ("a row without a sequence", 8, [[1]]),
    ("a row that does not continue", 8, [withheld(2)]),
]:
    bad_part(f"part: {name}", fork_exe3=exe3(field, value))
bad_part("part: another first row than its key", fork_exe3=exe3(7, 2),
         rows=change(1, key=[FORK, 1]))
bad_part("part: a field missing", fork_exe3=FORK_EXE3[:8])
bad_part("part: no rows below the head",
         fork_exe3=part(FORK, [], parent=ROOT, fork_seq=1, head=1))
passes("member: the Fork not saved", rows=change(1, unsaved=True))
bad_records("member: more Events than the history", counts=(1, 3))
bad_records("member: fewer Events than the history", counts=(1, 1))


# Two parts of the root, at members 1 and 2.
def halves(**second):
    first = part(ROOT, [event(1, b"one")], head=2)
    values = {"head": 2, "first": 2} | second
    return [first, part(ROOT, [event(values["first"], b"two")], **values)]


passes("parts: two parts", root_exe3=halves(), counts=(2, 2))
for name, changes in [
    ("another owner", {"owner": None}),
    ("another Fork point", {"parent": FROZEN, "fork_seq": 1}),
    ("another head", {"head": 3}),
]:
    bad_part(f"parts: {name}", root_exe3=halves(**changes), counts=(2, 2))


def split(first_rows, second_first, second_rows, head):
    return [
        part(ROOT, [kept(n) for n in first_rows], head=head),
        part(ROOT, [kept(n) for n in second_rows], head=head, first=second_first),
    ]


def kept(position):
    return event(position, b"kept")


def keyed(first):
    """The second root row under another first sequence than its part's."""
    return change(1, key=[ROOT, first])


bad_part("parts: a gap", 1, root_exe3=split([1], 3, [3], 3), counts=(3, 2))
bad_part("parts: an overlap", 1, root_exe3=split([1, 2], 2, [2, 3], 3), counts=(3, 2))
bad_part("parts: an empty last part", root_exe3=split([1, 2], 3, [], 2), counts=(2, 2),
         rows=keyed(3))
bad_part("parts: short of the head", root_exe3=split([1], 2, [2], 3), counts=(3, 2),
         rows=keyed(2))
bad_manifest("parts: the first row after 1", rows=change(0, key=[ROOT, 2]))


def two_records(table):
    table[1]["record"] = "fork"


bad_manifest("parts: two record digests", root_exe3=halves(), counts=(2, 2),
             rows=two_records)


def one_record(table):
    table[1]["record"] = None


bad_manifest("parts: a record digest on one part", root_exe3=halves(), counts=(2, 2),
             rows=one_record)


# The series field of one volume.
def later(**changes):
    values = {
        "volume": 2,
        "series_id": bytes([0x50]) * 16,
        "previous": bytes([0x50]) * 16,
        "start": [2, 1, REVISION, 1],
    } | changes
    return values


def results(name, expected, **changes):
    case(name, None, build(**changes), results=expected)


PLAIN = ["NotRecomputed", "OnlyGatewayCanCheck"]
UNCHECKED = ["AncestorsNotChecked", "OnlyGatewayCanCheck"]
passes("series: a later volume", **later())
passes("series: a volume with a next one", next_at=[1, ABSENT, 1, None])
for name, position in [
    ("a revision", [2, 2, OPTION, 1]),
    ("a part", [1, ABSENT, 2, 3]),
    ("the root", [3, ABSENT, 1, None]),
    ("inside the root", [3, ABSENT, 3, 3]),
]:
    passes(f"series: start at {name}", **later(start=position))
for name, changes in [
    ("volume 0", {"volume": 0}),
    ("no series ID", {"series_id": None}),
    ("another series ID in volume 1", {"series_id": bytes([0x50]) * 16}),
    ("a predecessor in volume 1", {"previous": bytes([0x50]) * 16}),
    ("a start in volume 1", {"start": [2, 1, REVISION, 1]}),
    ("no predecessor", later(previous=None)),
    ("no start", later(start=None)),
]:
    bad_manifest(f"series: {name}", **changes)
for name, position in [
    ("not an array", 1),
    ("three items", [1, ABSENT, 1]),
    ("section not a number", ["1", ABSENT, 1, None]),
    ("section 0", [0, ABSENT, 1, None]),
    ("section 4", [4, ABSENT, 1, None]),
    ("first row 0", [1, ABSENT, 0, None]),
    ("first row not a number", [1, ABSENT, "1", None]),
    ("head not a number", [1, ABSENT, 2, "3"]),
    ("no head past row 1", [1, ABSENT, 2, None]),
    ("a head at row 1", [1, ABSENT, 1, 3]),
    ("a first row past the head", [1, ABSENT, 4, 3]),
    ("a short ID", [1, ABSENT[:15], 1, None]),
    ("revision kind 3", [2, 3, OPTION, 1]),
    ("revision 0", [2, 1, OPTION, 0]),
]:
    bad_manifest(f"position: start {name}", **later(start=position))
    bad_manifest(f"position: next {name}", next_at=position)
bad_manifest("position: next leaves out a listed Timeline", next_at=[1, FROZEN, 1, None])
def unrecorded_halves(table):
    table[0]["record"] = None
    table[1]["record"] = None


bad_manifest("position: a part at the next position", next_at=[1, ROOT, 2, 2],
             root_exe3=halves(), counts=(2, 2), rows=unrecorded_halves)


def unrecorded_root(table):
    table[0]["record"] = None


def cut_root(**changes):
    """A volume that ends inside the root, which then has no record."""
    return {
        "root_exe3": part(ROOT, [kept(1)], head=2),
        "next_at": [1, ROOT, 2, 2],
        "rows": unrecorded_root,
        "entries": lambda entries: entries[1:],
        "counts": (2, 2),
    } | changes


results("cut: the root goes on", ["OnlyGatewayCanCheck"], **cut_root())
bad_manifest("cut: a record of a cut Timeline", root_exe3=part(ROOT, [kept(1)], head=2),
             next_at=[1, ROOT, 2, 2], counts=(2, 2))
bad_part("cut: another head than the next position", 1,
         **cut_root(next_at=[1, ROOT, 2, 3]))
bad_part("cut: a row short of the next position", 1,
         **cut_root(next_at=[1, ROOT, 3, 3],
                    root_exe3=part(ROOT, [kept(1)], head=3)))
bad_records("cut: skipped", **cut_root(skipped=[[ROOT, 1]]))


def continued_root(head=2, **changes):
    """A later volume that starts inside the root."""
    return later(start=[1, ROOT, 2, head]) | {
        "root_exe3": part(ROOT, [kept(2)], head=2, first=2),
        "rows": unrecorded_root,
        "entries": lambda entries: entries[1:],
        "counts": (2, 2),
    } | changes


results("cut: the root continued", ["OnlyGatewayCanCheck"], **continued_root())
bad_part("cut: another head than the start position", 1, **continued_root(head=3))
bad_manifest("cut: the first row before the start position",
             **continued_root(rows=change(0, key=[ROOT, 1], record=None)))


# Plain results of a Fork.
def member(timeline, parent, fork_seq, events, **changes):
    return part(timeline, events, parent=parent, fork_seq=fork_seq, **changes)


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
    own_withheld = any(item[0] == 1 for item in root[8])
    redacted = inherits_withheld or own_withheld
    marked = {"state": 1, "claim": 1, "evaluator": [0, 0, 1, 0, 1]}

    def table(items):
        items[1].update(state=0, claim=0, evaluator=[0, 0, 1, 0, 0])
        if own_withheld:
            items[0].update(marked)
        if grand:
            items[2].update(state=0, claim=0, evaluator=[0, 0, 1, 0, 0], data=cbor(grand))
            if any(item[0] == 1 for item in grand[8]):
                items[2].update(marked)
        if rows:
            rows(items)

    inherited = (root[5] or 0) + root[6]
    return {
        "root_exe3": root,
        "fork_exe3": member(FORK, parent, fork_seq, [kept(1)]),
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
bad_part("plain: an ancestor that is not an EXE3", 3,
         **plain_fork(root=FORKED, grand=["EXE2"] + CLEAN[1:]))

# A volume that is not a whole series.
NOT_WHOLE = {"next_at": [1, ABSENT, 1, None]}
results("lone: the parent in the volume", ["NotRecomputed", "NotRecomputed"],
        **plain_fork(**NOT_WHOLE))
results("lone: a parent that is not listed", ["NotRecomputed", "AncestorsNotChecked"],
        **plain_fork(parent=ABSENT, **NOT_WHOLE))
results("lone: a parent that is not listed, later volume",
        ["NotRecomputed", "AncestorsNotChecked"],
        **plain_fork(parent=ABSENT, **later()))


def upper_parent(rows, **changes):
    """A later volume holding only the parent's rows 3 and 4, and the Fork."""
    values = later(start=[1, ROOT, 3, 4]) | {
        "root_exe3": part(ROOT, rows, head=4, first=3),
        "fork_exe3": member(FORK, ROOT, 3, [kept(1)]),
        "entries": lambda entries: entries[1:],
        "counts": (4, 4),
        "disclosures": (0, 0),
        "claims": ("exact", "exact"),
    }

    def table(items):
        state = 1 if any(item[0] == 1 for item in rows) else 0
        items[0].update(key=[ROOT, 3], record=None, state=state, claim=state,
                        evaluator=[0, 0, 1, 0, state])
        items[1].update(state=0, claim=0, evaluator=[0, 0, 1, 0, 0])

    return values | {"rows": table} | changes


results("lone: only upper rows of the parent", ["AncestorsNotChecked"],
        **upper_parent([kept(3), kept(4)]))
results("lone: upper rows withheld after the Fork point", ["AncestorsNotChecked"],
        **upper_parent([kept(3), withheld(4)]))
bad_records("lone: an upper row withheld at the Fork point",
            **upper_parent([withheld(3), kept(4)]))


# A series: saved volumes and what the series check says of them.
def volume_export(number, table, *, entries=(), epoch=EPOCH, **changes):
    """Volume `number`: its rows, and an EXP1 member when it has records.

    `entries` are (Timeline, Event count, parts, Fork point) of plain results.
    """
    export_id = bytes([0x50 + number]) * 16
    records = {}
    listed_entries = []
    for timeline, count, parts, fork_seq in entries:
        fields = fields_of(timeline, count, [cbor(item) for item in parts], fork_seq,
                           "exact", profile(), LICENCE)
        records[timeline] = cbor(fields)
        listed_entries.append([timeline, count, records[timeline], 0, bytes(32)])
    table = list(table)
    for item in table:
        if item["class"] == 1 and item["key"][0] in records:
            item["record"] = item["key"][0]
    if entries:
        inputs = [profile()[0], TPS1, None, LICENCE]
        replay = cbor(["EXP1", 1, export_id, inputs, listed_entries, []])
        table.append(records_row(replay, export_id))
    values = {
        "export_id": export_id,
        "volume": number,
        "series_id": bytes([0x51]) * 16,
        "previous": None if number == 1 else bytes([0x4F + number]) * 16,
    } | changes
    return {"members": manifest_of(table, records=records, **values), "epoch": epoch}


series_cases = []


def series(name, volumes, *, verdict="Complete", gap=None, error=None, results=None,
           epochs=(1,)):
    series_cases.append({
        "name": name,
        "keys": [key_line(signer(epoch)[1], epoch) for epoch in epochs],
        "volumes": [
            {
                "signature": signature_of(volume["members"][0], volume["epoch"]),
                "members": [blob(data) for data in volume["members"]],
            }
            for volume in volumes
        ],
        "verdict": None if error else verdict,
        "gap": gap,
        "error": error,
        "results": results,
    })


def broken(name, volumes, gap, **expected):
    series(name, volumes, verdict="NotComplete", gap=gap, **expected)


# The parent in volume 1 and its Fork in volume 2.
PARENT = part(ROOT, [kept(1), kept(2)])
CHILD = member(FORK, ROOT, 2, [kept(1)])
TAKEN = [1, FORK, 1, None]
FIRST = volume_export(1, [part_row(PARENT)], entries=[(ROOT, 2, [PARENT], None)],
                      next_at=TAKEN)
SECOND = volume_export(2, [part_row(CHILD)], entries=[(FORK, 3, [CHILD], 2)], start=TAKEN)
series("parent before child", [FIRST, SECOND],
       results=[["NotRecomputed"], ["NotRecomputed"]])
series("volumes given in another order", [SECOND, FIRST],
       results=[["NotRecomputed"], ["NotRecomputed"]])

# The Fork in volume 1 and its parent in volume 2.
ELDER = member(EARLY, ROOT, 2, [kept(1)])
UNTAKEN = [1, ROOT, 1, None]
series("child before parent", [
    volume_export(1, [part_row(ELDER)], entries=[(EARLY, 3, [ELDER], 2)], next_at=UNTAKEN),
    volume_export(2, [part_row(PARENT)], entries=[(ROOT, 2, [PARENT], None)],
                  start=UNTAKEN),
], results=[["NotRecomputed"], ["NotRecomputed"]])
series("an ancestor in no volume", [
    volume_export(1, [part_row(ELDER)], entries=[(EARLY, 3, [ELDER], 2)],
                  next_at=[2, 1, REVISION, 1]),
    volume_export(2, [], start=[2, 1, REVISION, 1]),
], results=[["AncestorsNotChecked"], []])

# A parent cut across volumes, before and after the Fork point of 3.
CUT = [1, ROOT, 3, 4]


def cut_series(lower, upper):
    child = member(EARLY, ROOT, 3, [kept(1)])
    low = part(ROOT, lower, head=4)
    high = part(ROOT, upper, head=4, first=3)
    return [
        volume_export(1, [part_row(child), part_row(low)],
                      entries=[(EARLY, 4, [child], 3)], next_at=CUT),
        volume_export(2, [part_row(high)], start=CUT),
    ]


series("a cut parent", cut_series([kept(1), kept(2)], [kept(3), kept(4)]),
       results=[["NotRecomputed"], []])
series("a cut parent withheld after the Fork point",
       cut_series([kept(1), kept(2)], [kept(3), withheld(4)]),
       results=[["NotRecomputed"], []])
for name, lower, upper in [
    ("below the cut", [withheld(1), kept(2)], [kept(3), kept(4)]),
    ("at the Fork point", [kept(1), kept(2)], [withheld(3), kept(4)]),
]:
    series(f"a cut parent withheld {name}", cut_series(lower, upper),
           error="volume directory 0: ReplayRecords")

# Frozen parts cover only up to the next one.
LOW = [1, ROOT, 3, 6]
series("a split Timeline frozen", [
    volume_export(1, [frozen_row(ROOT)], next_at=LOW),
    volume_export(2, [frozen_row(ROOT, 3), frozen_row(ROOT, 5)], start=LOW),
], verdict="CompleteWithoutBytes")
UPPER = part(ROOT, [kept(3), kept(4)], head=4, first=3)
series("frozen between two saves", [
    volume_export(1, [part_row(part(ROOT, [kept(1), kept(2)], head=4))], next_at=CUT),
    volume_export(2, [frozen_row(ROOT, 3)], start=CUT),
], verdict="CompleteWithoutBytes")
series("frozen before the first save", [
    volume_export(1, [frozen_row(ROOT)], next_at=CUT),
    volume_export(2, [part_row(UPPER)], start=CUT),
], verdict="CompleteWithoutBytes")

# Two export keys.
rotated = [FIRST, volume_export(2, [part_row(CHILD)], entries=[(FORK, 3, [CHILD], 2)],
                                start=TAKEN, epoch=2)]
series("two key epochs", rotated, epochs=(1, 2),
       results=[["NotRecomputed"], ["NotRecomputed"]])
series("a key epoch without its key", rotated, error="volume directory 1: SignatureKey")

# Links.
THIRD_AT = [2, 1, REVISION, 1]
middle = volume_export(2, [part_row(CHILD)], start=TAKEN, next_at=THIRD_AT)
third = volume_export(3, [], start=THIRD_AT)
series("three volumes", [FIRST, middle, third])
broken("no volume 1", [SECOND], "Volume(1)")
broken("the last volume missing", [FIRST], "Volume(2)",
       results=[["NotRecomputed"]])
broken("a middle volume missing", [FIRST, third], "Volume(2)")
broken("a volume twice", [FIRST, SECOND, SECOND], "Volume(3)")
for name, field, changes in [
    ("another series", "SeriesId", {"series_id": bytes([0x99]) * 16}),
    ("another predecessor", "PreviousExportId", {"previous": bytes([0x99]) * 16}),
    ("another start", "Start", {"start": [1, FROZEN, 1, None]}),
    ("another Principal", "Principal", {"principal": bytes([0x99]) * 16}),
    ("another actor", "Actor", {"actor": bytes([0x99]) * 16}),
    ("other classes", "Include", {"include": [1]}),
]:
    swapped = volume_export(2, [part_row(CHILD)], **{"start": TAKEN} | changes)
    broken(f"link: {name}", [FIRST, swapped], f"Link(2, {field})")


def carried(upper, head=4):
    """Volume 2 after a volume 1 that ends inside the root."""
    low = part(ROOT, [kept(1), kept(2)], head=4)
    return [
        volume_export(1, [part_row(low)], next_at=CUT),
        volume_export(2, upper, start=CUT),
    ]


series("a Timeline carried on", carried([part_row(UPPER)]))
broken("a cut Timeline not carried on", carried([]), "Timeline(2)")
broken("another owner in the next volume",
       carried([part_row(part(ROOT, [kept(3), kept(4)], head=4, first=3, owner=None))]),
       "Timeline(2)")
broken("a cut Timeline never listed before",
       [volume_export(1, [], next_at=CUT), volume_export(2, [part_row(UPPER)], start=CUT)],
       "Timeline(2)")
broken("a Timeline listed again",
       [FIRST, volume_export(2, [part_row(PARENT)], start=TAKEN)], "Timeline(2)")
unsaved = volume_export(2, [part_row(CHILD) | {"unsaved": True}], start=TAKEN)
broken("a member not saved", [FIRST, unsaved], None)
tampered = volume_export(2, [part_row(CHILD)], start=TAKEN)
tampered["members"][1] = cbor(part(FORK, [kept(1)]))
series("a changed member", [FIRST, tampered],
       error="volume directory 1: MemberMismatch(1)")

base = build()
corpus = {
    "trusted_key": key_line(public),
    "signature": signature_of(base[0]),
    "members": [None if data is None else data.hex() for data in base],
    "cases": cases,
    "series": series_cases,
    "blobs": blobs,
}
target = Path(__file__).with_name("saved_export.json")
target.write_text(json.dumps(corpus, separators=(",", ":")) + "\n")
print(len(cases), "cases,", len(series_cases), "series,", target.stat().st_size, "bytes")
