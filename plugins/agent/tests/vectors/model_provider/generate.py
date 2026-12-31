"""Write the model provider record vectors.

An independent encoder of `PCR1`, `SRC1`, `SLT1`, `PIR1`, `PQR1` V2, `RCK1`,
`RIR1` and `PDR2`, with its own CBOR writer and BLAKE3, sharing no code with the
plugin. It needs the standard library only. Regenerate with:

    PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3.11 generate.py
"""

import json
from pathlib import Path

HERE = Path(__file__).parent

IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
ORDER = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
QUARTERS = (
    (0, 4, 8, 12),
    (1, 5, 9, 13),
    (2, 6, 10, 14),
    (3, 7, 11, 15),
    (0, 5, 10, 15),
    (1, 6, 11, 12),
    (2, 7, 8, 13),
    (3, 4, 9, 14),
)
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8
KEYED, KEY_CONTEXT, KEY_MATERIAL = 16, 32, 64
MASK = 0xFFFFFFFF


def rotate(value, bits):
    return ((value >> bits) | (value << (32 - bits))) & MASK


def compress(chaining, message, counter, length, flags):
    state = [*chaining, *IV[:4], counter & MASK, counter >> 32, length, flags]
    for _ in range(7):
        for index, (a, b, c, d) in enumerate(QUARTERS):
            for word, first, second in ((0, 16, 12), (1, 8, 7)):
                state[a] = (state[a] + state[b] + message[2 * index + word]) & MASK
                state[d] = rotate(state[d] ^ state[a], first)
                state[c] = (state[c] + state[d]) & MASK
                state[b] = rotate(state[b] ^ state[c], second)
        message = [message[i] for i in ORDER]
    return [state[i] ^ state[i + 8] for i in range(8)]


def words(data):
    padded = data.ljust(64, b"\0")
    return [int.from_bytes(padded[i : i + 4], "little") for i in range(0, 64, 4)]


def subtree(data, key, counter, mode, root):
    if len(data) <= 1024:
        blocks = [data[i : i + 64] for i in range(0, len(data), 64)] or [b""]
        chaining = key
        for index, block in enumerate(blocks):
            flags = mode
            if index == 0:
                flags |= CHUNK_START
            if index == len(blocks) - 1:
                flags |= CHUNK_END | (ROOT if root else 0)
            chaining = compress(chaining, words(block), counter, len(block), flags)
        return chaining
    left = 1024
    while left * 2 < len(data):
        left *= 2
    children = subtree(data[:left], key, counter, mode, False)
    children += subtree(data[left:], key, counter + left // 1024, mode, False)
    flags = mode | PARENT | (ROOT if root else 0)
    return compress(key, children, 0, 64, flags)


def digest(data, key=IV, mode=0):
    output = subtree(data, key, 0, mode, True)
    return b"".join(word.to_bytes(4, "little") for word in output)


def keyed(key, data):
    return digest(data, words(key)[:8], KEYED)


def derive(context, material):
    context_key = digest(context.encode(), IV, KEY_CONTEXT)
    return digest(material, words(context_key)[:8], KEY_MATERIAL)


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | extra]) + value.to_bytes(size, "big")
    raise ValueError(value)


def cbor(value):
    """RFC 8949 deterministic CBOR of the types these records use."""
    if value is None:
        return b"\xf6"
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    return head(4, len(value)) + b"".join(map(cbor, value))


def fill(byte, length=32):
    return bytes([byte]) * length


def span(start):
    return bytes(range(start, start + 16))


TIMELINE, RESIDENT, PLUGIN = span(0x00), span(0x10), span(0x20)
FRIEND, PLACE = span(0x30), span(0x40)
PROVENANCE_KEY = fill(0x0B)
SECTION_KEYS = [fill(0x50 + code) for code in range(5)]
SEED_DRAW = 0xFEDCBA9876543210
CONFIGURATION = [0, fill(0x31)]

V1_FIELDS = [
    TIMELINE,
    42,
    RESIDENT,
    7,
    fill(0xAA),
    PLUGIN,
    "1.0.0",
    fill(0xBB),
    "local-1",
    "v1",
    fill(0xCC),
]


def content(magic, root_domain, section_domain, sections):
    encoded = [cbor(section) for section in sections]
    digests = [
        keyed(SECTION_KEYS[code], section_domain + bytes([code]) + section)
        for code, section in enumerate(encoded)
    ]
    record = head(4, 7) + cbor(magic) + cbor(1) + b"".join(encoded)
    return record, keyed(PROVENANCE_KEY, root_domain + cbor(digests)), digests


def by_content(entry):
    return digest(cbor(entry))


def observed_order(item):
    return (item[1], item[2], by_content(item))


def memory_order(entry):
    return (-entry[2], by_content(entry))


def prompt_content():
    entities = [
        [RESIDENT, 1, "Ada"],
        [FRIEND, 1, "Bo"],
        [PLACE, 2, "Well"],
        [1, 0],
        [2, 1],
    ]
    observed = [
        [0, 5, RESIDENT, 1, [3, PLACE]],
        [0, 5, RESIDENT, 1, [1, True]],
        [1, 4, FRIEND, [2, RESIDENT, None, [[0, -12]]], "hello"],
        [1, 3, FRIEND, [3, None, PLACE, []], None],
        [0, 5, PLACE, 1, [2, 4]],
        [1, 5, FRIEND, [3, None, None, []], None],
    ]
    memory = [
        [1, [[3, FRIEND], [2, 9]], 40],
        [1, [[0, 300]], 40],
        [2, [[3, PLACE]], 90],
    ]
    state = [
        RESIDENT,
        3,
        sorted([[4, 10], [2, -3]]),
        sorted([[FRIEND, 100, -500, 7], [PLACE, 1, 0, 0]]),
    ]
    catalogue = [
        [[2, FRIEND, None, []], 8],
        [[1, None, None, [[2, 5]]], None],
    ]
    past = [
        (6, [2, 0, None, []]),
        (2, [3, FRIEND, 0, [[1, False]]]),
        (6, [1, None, None, []]),
    ]
    acts = [act for _, act in sorted(past, key=lambda p: (p[0], by_content(p[1])))]
    return content(
        b"PCR1",
        b"PiglorOS.PromptContent.v1\0",
        b"PiglorOS.PromptContent.Section.v1\0",
        [
            [entities, sorted(observed, key=observed_order)],
            sorted(memory, key=memory_order),
            state,
            sorted(catalogue, key=cbor),
            acts,
        ],
    )


def speech_content():
    entities = [[RESIDENT, 1, "Ada"], [PLACE, 2, "Well"], [1, 0], [2, 1], [3, 1]]
    observed = [
        [1, 6, RESIDENT, [2, PLACE, None, []], "hi"],
        [0, 2, PLACE, 1, [2, 4]],
    ]
    memory = [[2, [[3, PLACE]], -1]]
    return content(
        b"SRC1",
        b"PiglorOS.SpeechRenderContent.v1\0",
        b"PiglorOS.SpeechRenderContent.Section.v1\0",
        [
            [entities, sorted(observed, key=observed_order)],
            memory,
            [RESIDENT, 3],
            [8, "greet.v1", "en", 280],
            [8, [2, 2, PLACE, [[0, 1]]]],
        ],
    )


def check(slot, root, sections):
    return [slot, root, sections, fill(0x06), *CONFIGURATION, fill(0xAA), fill(0x07), SEED_DRAW]


def tag(kind, fields):
    tagged = cbor([kind, *fields])
    return keyed(PROVENANCE_KEY, b"PiglorOS.ProviderFixtureKey.v1\0" + tagged)


def issued(record):
    return digest(b"PiglorOS.RequestIssued.v1\0" + cbor(record))


def decided(record):
    return digest(b"PiglorOS.DecisionRecord.v2\0" + cbor(record))


def vectors():
    prompt, prompt_root, prompt_sections = prompt_content()
    speech, speech_root, speech_sections = speech_content()
    v1_hash = derive("pigloros.agent.request.v1", cbor([b"PQR1", 1, *V1_FIELDS]))

    slot = [RESIDENT, 7, 0, 0]
    coordinates = [fill(0x04, 16), 7, 2, RESIDENT, ["pigloros.model.choice.v1", 0]]
    bound_input = [
        b"PIR1",
        1,
        v1_hash,
        fill(0x01),
        fill(0x02),
        prompt_root,
        fill(0x03),
        *CONFIGURATION,
        1,
        coordinates,
        SEED_DRAW,
        slot,
        fill(0x05),
    ]
    input_digest = digest(b"PiglorOS.ProviderInput.v1\0" + cbor(bound_input))
    request = [b"PQR1", 2, *V1_FIELDS, input_digest]
    request_hash = derive("pigloros.agent.request.v2", cbor(request))

    decision_fields = check(slot, prompt_root, prompt_sections)
    decision_check = [b"RCK1", 1, *decision_fields]
    decision_tag = tag(0, decision_fields)

    render_slot = [RESIDENT, 9, 1, 65535]
    render_fields = check(render_slot, speech_root, speech_sections)
    render_check = [b"RCK1", 1, *render_fields]
    render_tag = tag(1, render_fields)
    render_hash = fill(0x08)

    decision = [b"RIR1", 1, 0, bound_input, request_hash, decision_check, decision_tag]
    render = [b"RIR1", 1, 1, render_hash, render_check, render_tag]
    parent = issued(decision)
    reissue = [b"RIR1", 1, 2, bound_input, request_hash, decision_check, decision_tag, parent]
    render_reissue = [b"RIR1", 1, 3, render_hash, render_check, render_tag, issued(render)]
    refused = [b"RIR1", 1, 4, issued(render), render_slot, 4]

    by_reason = {
        "consent": 1,
        "unavailable": 2,
        "changed": 3,
    }
    by_tier = {"live": 0, "strict": 2}

    result = [0, 2, -1, None, "ok", [fill(0x09)]]
    attempt = [0, 0, fill(0x0A)]
    speech_request = [b"SRQ1", 1, 5]

    def decision_record(form, response, attempts):
        return [
            b"PDR2",
            2,
            form,
            request,
            request_hash,
            bound_input,
            decision_tag,
            slot,
            response,
            result,
            attempts,
        ]

    def render_record(form, response, attempts):
        return [
            b"PDR2",
            2,
            form,
            speech_request,
            render_hash,
            render_tag,
            render_slot,
            response,
            result,
            attempts,
        ]

    records = {
        "slot": slot,
        "render_slot": render_slot,
        "input": bound_input,
        "request": request,
        "decision_check": decision_check,
        "render_check": render_check,
        "issued_decision": decision,
        "issued_render": render,
        "issued_reissue": reissue,
        "issued_render_reissue": render_reissue,
        "issued_refused": refused,
        "record_decision": decision_record(0, fill(0x0C), [attempt, attempt]),
        "record_render": render_record(1, None, []),
        "record_reissued": decision_record(2, None, [attempt]),
        "record_render_reissued": render_record(3, fill(0x0C), [attempt]),
    }
    for name, reason in by_reason.items():
        records[f"issued_refused_{name}"] = [*refused[:5], reason]
    for name, tier in by_tier.items():
        records[f"input_{name}"] = [*bound_input[:9], tier, *bound_input[10:]]
    output = {name: cbor(record) for name, record in records.items()}
    output |= {
        "prompt_content": prompt,
        "prompt_root": prompt_root,
        "prompt_sections": b"".join(prompt_sections),
        "speech_content": speech,
        "speech_root": speech_root,
        "speech_sections": b"".join(speech_sections),
        "input_digest": input_digest,
        "request_hash": request_hash,
        "decision_check_digest": digest(b"PiglorOS.ReplayCheck.v1\0" + cbor(decision_check)),
        "decision_tag": decision_tag,
        "render_tag": render_tag,
        "issued_decision_digest": parent,
        "issued_render_digest": issued(render),
        "record_decision_hash": decided(records["record_decision"]),
    }
    return {name: value.hex() for name, value in output.items()}


def self_check():
    """Known BLAKE3 values and the plugin's published V1 request hash."""
    key = b"whats the Elvish word for friend"
    assert keyed(key, b"").hex().startswith("92b2b75604ed3c76")
    assert digest(b"").hex().startswith("af1349b9f5f9a1a6")
    two_chunks = bytes(i % 251 for i in range(1025))
    assert digest(two_chunks).hex().startswith("d00278ae47eb27b3")
    fixture = cbor([b"PQR1", 1, *V1_FIELDS])
    assert derive("pigloros.agent.request.v1", fixture).hex().startswith("8731b27ef5498519")


if __name__ == "__main__":
    self_check()
    text = json.dumps(vectors(), indent=2, sort_keys=True)
    (HERE / "vectors.json").write_text(text + "\n")
