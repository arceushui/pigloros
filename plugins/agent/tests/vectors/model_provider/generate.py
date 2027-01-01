"""Write the model provider record vectors.

An independent encoder of `PCR1`, `SRC1`, `SLT1`, `PIR1`, `PQR1` V2, `RCK1`,
`RIR1`, `PDR2`, `PDP1` and `PAA1` version 2, `LAR1`, `MAC1`, `MEE1`, the consent
answers, `RSS1` and `RST1`, with their digests, using its own CBOR writer,
BLAKE3 and exponential table and sharing no code with the plugin. It needs the
standard library only. Regenerate with:

    PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3.11 generate.py
"""

import json
import math
import struct
from decimal import Decimal, localcontext
from fractions import Fraction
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

    speech_request = [b"SRQ1", 1, 5]
    mac1, mee1_cpu, mee1_gpu = closure_records()
    loaded_weights = domain_digest(b"PiglorOS.LoadedWeights.v1\0", mac1[3])
    mee1_digest = domain_digest(b"PiglorOS.ModelExecutionEnvironment.v1\0", mee1_cpu)
    weight_vector = domain_digest(b"PiglorOS.WeightVector.v1\0", WEIGHT_VECTORS)

    local = [0, None, loaded_weights, mee1_digest]
    local_chosen = [0, weight_vector, loaded_weights, mee1_digest]
    hosted_nulls = [1, None, None]
    failed = [b"LAR1", 1, 0, 1, None, mee1_digest, None]
    answered = [b"LAR1", 1, 1, 0, loaded_weights, mee1_digest, 15]
    only = [b"LAR1", 1, 0, 0, loaded_weights, mee1_digest, 15]
    hosted_attempt = [0, 0, fill(0x0A)]
    answer = [b"PDP1", 2, 0, CHOICE, 2336]
    no_action = [b"PDP1", 2, 1]
    response = derive("pigloros.agent.response.v2", cbor(answer))

    def decision_record(form, response_digest, outcome, provider, attempts):
        return [
            b"PDR2",
            2,
            form,
            request,
            request_hash,
            bound_input,
            decision_tag,
            slot,
            response_digest,
            [0, outcome, provider],
            attempts,
        ]

    def render_record(form, outcome, provider, attempts):
        return [
            b"PDR2",
            2,
            form,
            speech_request,
            render_hash,
            render_tag,
            render_slot,
            None,
            [1, outcome, provider],
            attempts,
        ]

    def unsent(reason):
        return [b"PDR2", 2, 4, [b"PQR1", 1, *V1_FIELDS], v1_hash, slot, reason]

    words = [0, fill(0x0D), 3, 1]
    chosen = decision_record(0, response, [0, CHOICE, 2336], local_chosen, [failed, answered])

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
        "record_decision": chosen,
        "record_render": render_record(1, words, hosted_nulls, []),
        "record_reissued": decision_record(2, None, [1, 12, None], None, []),
        "record_render_reissued": render_record(3, words, hosted_nulls, [hosted_attempt]),
        "record_revoked": decision_record(0, None, [1, 13, 812], local, [only]),
        "record_closed": decision_record(0, None, [1, 18, None], local, [only]),
        "record_rejected": decision_record(
            0, None, [1, 2, None], hosted_nulls, [hosted_attempt]
        ),
        "record_withheld": render_record(1, [1, 16, None, 4, 2], local, [only]),
        "record_unsent_unavailable": unsent(1),
        "record_unsent_content": unsent(10),
        "record_unsent_too_large": unsent(14),
        "response_answer": answer,
        "response_no_action": no_action,
        "action": [b"PAA1", 2, CHOICE, 2336, 7, fill(0xAA), decided(chosen)],
        "attempt_failed": failed,
        "attempt_answered": answered,
        "closure": mac1,
        "environment_cpu": mee1_cpu,
        "environment_gpu": mee1_gpu,
        "issued_refused_prompt": [*refused[:5], 5],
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
        "response_digest": response,
        "attempt_failed_digest": domain_digest(b"PiglorOS.LocalAttempt.v1\0", failed),
        "attempt_answered_digest": domain_digest(b"PiglorOS.LocalAttempt.v1\0", answered),
        "closure_digest": domain_digest(b"PiglorOS.ModelArtifactClosure.v1\0", mac1),
        "environment_cpu_digest": mee1_digest,
        "environment_gpu_digest": domain_digest(
            b"PiglorOS.ModelExecutionEnvironment.v1\0", mee1_gpu
        ),
        "loaded_weights_digest": loaded_weights,
        "weight_vector_digest": weight_vector,
        # Log-probabilities nearer zero than one half, whose fixed point divides.
        "weights_of_small_scores": step_weights([-0.01, -0.1, -0.125, -1.5], 100, 0),
    }
    for name, record in records.items():
        if name.startswith("record_unsent") or name in HASHED:
            output[f"{name}_hash"] = decided(record)
    output |= state_vectors()
    output |= framing_vectors(prompt_root, mac1, output)
    return {name: value.hex() for name, value in output.items()}


def domain_digest(domain, value):
    return digest(domain + cbor(value))


HASHED = ("record_revoked", "record_closed", "record_rejected", "record_withheld")
CHOICE = [[3, FRIEND, None, []], 8]
WEIGHT_VECTORS = [
    [576813, 212207, 212207, 47349],
    [893332, 155244],
    [349526, 349525, 349525],
]


def exponential_table():
    """T[j] = floor(2^30 * 2^(-j / 4096)) with 60 decimal digits."""
    with localcontext() as context:
        context.prec = 60
        ln2 = Decimal(2).ln()
        table = [1 << 30]
        table += [int(Decimal(1 << 30) * (-ln2 * j / 4096).exp()) for j in range(1, 4096)]
    return b"".join(value.to_bytes(4, "big") for value in table)


def step_weights(scores, temperature_milli, top_k):
    """The weights of one step in parts per 2^20, in exact arithmetic."""
    table = exponential_table()
    exact = [Fraction(struct.unpack(">f", struct.pack(">f", s))[0]) for s in scores]
    fixed = [max(math.floor(score * 2**24), -(2**31)) for score in exact]
    # Stable, so that of equal scores the lower index ranks first.
    ranked = sorted(range(len(fixed)), key=lambda index: -fixed[index])
    kept = ranked[:1] if temperature_milli == 0 else ranked[: top_k or None]
    raw = [0] * len(fixed)
    for index in kept:
        below = fixed[index] - fixed[ranked[0]]
        tempered = below * 1000 // temperature_milli if temperature_milli else 0
        steps = -tempered * 4096 // 11_629_079
        entry = table[4 * (steps % 4096) :][:4]
        raw[index] = int.from_bytes(entry, "big") >> (steps // 4096)
    weights = [value * 2**20 // sum(raw) for value in raw]
    weights[weights.index(max(weights))] += 2**20 - sum(weights)
    return b"".join(weight.to_bytes(4, "big") for weight in weights)


def closure_records():
    def sized(size, byte):
        return [size, fill(byte)]

    weights = [
        ["model-00001-of-00002.safetensors", 4_000_000_000, fill(0x61)],
        ["model-00002-of-00002.safetensors", 1_500_000_000, fill(0x62)],
    ]
    mac1 = [
        b"MAC1",
        1,
        ["open-model", "1.0"],
        weights,
        sized(2_000_000, 0x63),
        ["decision", 1, *sized(4096, 0x64), 8192, 4096],
        [*sized(8192, 0x65), 256],
        ["engine", "0.9.1", *sized(90_000_000, 0x66)],
        sized(30_000, 0x67),
        ["q4", sized(1024, 0x68)],
        [1, 24, 4096, digest(exponential_table())],
        [1000, 0, 1],
        [False, False, False, False, False],
        [[sized(11_000, 0x69)], sized(500, 0x6A), sized(70_000, 0x6B)],
    ]
    cpu = [
        b"MEE1",
        1,
        [],
        [0, None],
        [["libc", "2.39"]],
        ["GenuineIntel", "Xeon 8480+", ["avx2", "avx512f"]],
        [["bios", "1.4.2"]],
        "0x2b000603",
        1,
        [0, None],
    ]
    gpu = [
        b"MEE1",
        1,
        [["NVIDIA", "H100", 2, "550.54.15"], ["NVIDIA", "L40S", 1, "550.54.15"]],
        [1, "12.4"],
        [["libc", "2.39"], ["cudnn", "9.1"]],
        ["AuthenticAMD", "EPYC 9654", ["avx2"]],
        [["gsp", "550.54.15"], ["vbios", "96.00.74"]],
        "0x0a101144",
        32,
        [1, "deterministic-v2"],
    ]
    return mac1, cpu, gpu


def state_vectors():
    """From the empty state at Tick 5, one ask of FRIEND at Tick 4."""
    values = [[3, FRIEND], [3, RESIDENT], [2, 8]]
    memory = [1, values, 100, 4]
    goal = [2, 0]
    relationship = [FRIEND, 10, 0, 0, 4, None]
    empty = [b"RSS1", 1, RESIDENT, None, [], [], []]
    state = [b"RSS1", 1, RESIDENT, 4, [memory], [goal], [relationship]]
    event = [b"RST1", 1, RESIDENT, 5, 4, [[0, memory]], [goal], [relationship]]
    later_relationship = [PLACE, 20, -7, 12, 8, 8]
    later = [
        b"RST1",
        1,
        RESIDENT,
        9,
        8,
        [[1, 1, values]],
        [[2, 5]],
        [[FRIEND], later_relationship],
    ]
    after = [b"RSS1", 1, RESIDENT, 8, [], [[2, 5]], [later_relationship]]
    records = {
        "state_empty": empty,
        "state": state,
        "state_later": after,
        "state_event": event,
        "state_event_removals": later,
    }
    output = {name: cbor(record) for name, record in records.items()}
    output["goal_rank"] = digest(
        b"PiglorOS.ResidentGoalAssignment.v1\0" + RESIDENT + (2).to_bytes(2, "big")
    )
    return output


def observation_snapshot():
    """The `OBS1` of one present `OBR1` record, as the trusted host writes it."""
    value = b"one observed value"
    record = [b"OBR1", 1, RESIDENT, "projection.profile", "profile.preferences", 0]
    record += [digest(value), TIMELINE, 7, "profile.v1"]
    record += [fill(3), fill(4), fill(5), fill(6)]
    record.append(domain_digest(b"PiglorOS.ObservationRecord.v1\0", record))
    principal = [b"PRN1", 1, fill(7, 16), "host.test"]
    snapshot = [b"OBS1", 1, principal, RESIDENT, PLUGIN, fill(0x22, 16)]
    snapshot += [TIMELINE, 7, TIMELINE, 9, fill(0x23), fill(0x24), [fill(0x25)]]
    snapshot += [fill(0x26), fill(0x27), 0, fill(0x28), fill(0x29), fill(6)]
    snapshot += [[cbor(record)], [[digest(value), value]], None, fill(0x2A)]
    snapshot.append(domain_digest(b"PiglorOS.ObservationSnapshot.v1\0", snapshot))
    return cbor(snapshot)


def framing_vectors(prompt_root, mac1, made):
    """One PIR1 and RCK1 pair whose every digest is computed from plaintexts."""
    observation = observation_snapshot()
    prompt = "You are Ada."
    # Given out of order; the list is encoded in order.
    answers = sorted([[FRIEND, 1, 16, True], [RESIDENT, 3, 32, False]])
    observation_digest = keyed(
        PROVENANCE_KEY,
        b"PiglorOS.ProviderInput.Observation.v1\0" + digest(observation),
    )
    state_digest = keyed(
        PROVENANCE_KEY, b"PiglorOS.ProviderInput.State.v1\0" + digest(made["state"])
    )
    prompt_digest = keyed(
        PROVENANCE_KEY, b"PiglorOS.ProviderInput.Prompt.v1\0" + prompt.encode()
    )

    def answers_digest(list_):
        return keyed(PROVENANCE_KEY, b"PiglorOS.ConsentAnswers.v1\0" + cbor(list_))

    render_digest = domain_digest(b"PiglorOS.PromptRender.v1\0", ["decision", 1, fill(0x71)])
    catalogue = [span(0x80), 1, [0, 1, 2], fill(0x72), None, fill(0x73)]
    catalogue_hash = domain_digest(b"PiglorOS.ModelCatalogue.v1\0", catalogue)
    decoding = domain_digest(b"PiglorOS.DecodingParameters.v1\0", [1000, 0, 1, 0, None])
    capped = domain_digest(b"PiglorOS.DecodingParameters.v1\0", [0, 5, 0, 0, 280])
    closure = [0, made["closure_digest"]]
    slot = [RESIDENT, 7, 0, 0]
    coordinates = [fill(0x04, 16), 7, 0, RESIDENT, ["pigloros.model.choice.v1", 0]]
    bound_input = [
        b"PIR1",
        1,
        fill(0x74),
        observation_digest,
        state_digest,
        prompt_root,
        prompt_digest,
        *closure,
        2,
        coordinates,
        SEED_DRAW,
        slot,
        answers_digest([]),
    ]
    sections = prompt_content()[2]
    check_record = [
        b"RCK1",
        1,
        slot,
        prompt_root,
        sections,
        render_digest,
        *closure,
        catalogue_hash,
        decoding,
        SEED_DRAW,
    ]
    return {
        "observation": observation,
        "observation_digest": observation_digest,
        "state_digest": state_digest,
        "prompt_digest": prompt_digest,
        "answers_empty": cbor([]),
        "answers_empty_digest": answers_digest([]),
        "answers": cbor(answers),
        "answers_digest": answers_digest(answers),
        "answers_record_id": cbor([TIMELINE, slot]),
        "render_digest": render_digest,
        "catalogue_hash": catalogue_hash,
        "decoding_digest": decoding,
        "capped_decoding_digest": capped,
        "keyed_weight_vector_digest": keyed(
            fill(0x0F), b"PiglorOS.WeightVector.v1\0" + cbor([[1048575, 1], None, None])
        ),
        "table_digest": digest(exponential_table()),
        "bound_input": cbor(bound_input),
        "bound_check": cbor(check_record),
    }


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
