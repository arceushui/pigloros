"""Write the resident behaviour and safety record vectors.

`speech_model.py` gives the catalogues and commit checks, `step_model.py` the
resident's steps and state, and the model provider generator the CBOR writer and
BLAKE3. The policy, safety block and label records are written here. None of them
shares code with the plugin. Regenerate with:

    PYTHONDONTWRITEBYTECODE=1 /usr/bin/python3.11 generate.py
"""

import importlib.util
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

import speech_model  # noqa: E402
import step_model  # noqa: E402


def load(path):
    spec = importlib.util.spec_from_file_location("provider_vectors", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load(HERE.parent / "model_provider" / "generate.py")
cbor, digest, keyed, span = BASE.cbor, BASE.digest, BASE.keyed, BASE.span

PEOPLE = {"A": span(0xA0), "B": span(0xB0), "C": span(0xC0), "R": span(0x10)}
SOCIETY = span(0xD0)
INDEX = {"A": 0, "B": 1, "C": 2}
TOPICS = {"p": 1, "q": 2}
WEIGHTS = {
    "mix": dict(wait=2, greet=3, ask=2, tell=1, offer=2, accept=4, refuse=2, leave=3),
    "busy": dict(wait=0.01, greet=3, ask=3, tell=3, offer=3, accept=5, refuse=3, leave=2),
    "bye": dict(wait=1, greet=2, ask=1, tell=1, offer=1, accept=1, refuse=1, leave=30),
}

# w, d, K, Q, W, cap, fade, memory_max, rel_max, style, seed
RUNS = [
    (4, 1, 10, 10, 60, 3, 100, 64, 32, "mix", 1),
    (2, 2, 2, 3, 8, 2, 3, 3, 1, "busy", 2),
    (4, 4, 10, 10, 60, 3, 7, 24, 2, "busy", 3),
    (1, 1, 0, 1, 60, 16, 0, 64, 32, "bye", 4),
    (16, 8, 10, 30, 256, 16, 2, 20, 32, "mix", 5),
]
TICKS = 70

# code, (event, act or fact kind, role, topic), salience, reinforce
MEMORY_RULES = [
    (1, ("act", 2, "target", None), 100, 10),
    (2, ("act", 5, "actor", None), 200, 0),
    (3, ("act", 1, "target", None), 50, 5),
    (4, ("act", 3, "target", 1), 100, 1),
    (5, ("act", 4, "actor", None), 300, 7),
    (6, ("fact", 2, "observer", None), 120, 3),
    (7, ("act", 2, "observer", None), 900, 1),
]
# code, [((event, kind, role, topic), delta)], target
GOAL_RULES = [
    (1, [(("act", 1, "actor", None), 2)], 5),
    (2, [(("act", 2, "target", None), 1), (("act", 2, "target", 2), 3)], 100),
    (3, [(("fact", 2, "observer", None), 1)], 2),
]


def room(w, d, fade, memory_max, rel_max):
    return {
        "w": w,
        "d": d,
        "fade": fade,
        "memory_max": memory_max,
        "rel_max": rel_max,
        "goals_max": 2,
        "persons": set(),
        "memory_rules": MEMORY_RULES,
        "goal_rules": GOAL_RULES,
    }


def topic_code(topic):
    return None if topic is None else TOPICS[topic]


def entry_text(entry):
    kind, target, topic, names = entry
    named = "-" if names is None else str(names[0])
    code = "-" if topic is None else str(TOPICS[topic])
    return f"{step_model.CODES[kind]}:{INDEX[target]}:{code}:{named}"


def named_tick(names):
    return None if names is None else names[0]


def refusal(town, tick, dropped):
    """Reason 17 for the cap alone, else 18."""
    _, request, actor, target, kind, topic, names = dropped
    starting = kind in speech_model.START and names is None
    if not starting or town.said_lately(tick, actor, target, kind, topic):
        return 18
    closed = town.holding_back(tick, actor, target) or town.overtaken(
        tick, actor, target, kind, request
    )
    return 18 if closed else 17


def commit_row(act, outcome):
    return [
        INDEX[act[0]],
        INDEX[act[1]],
        step_model.CODES[act[2]],
        topic_code(act[3]),
        named_tick(act[4]),
        outcome,
    ]


def trace(w, d, goodbye, quiet, window, cap, fade, memory_max, rel_max, style, seed):
    rng = random.Random(seed)
    town = speech_model.Town(
        ["A", "B", "C"], ["p", "q"], w=w, d=d, K=goodbye, W=window, cap=cap, Q=quiet
    )
    rules = room(w, d, fade, memory_max, rel_max)
    states = {name: step_model.empty_state() for name in "ABC"}
    ticks, facts = [], []
    for tick in range(1, TICKS):
        acts_before, drops_before = len(town.acts), len(town.drops)
        town.commit(tick)
        rows = [
            commit_row((a.actor, a.target, a.kind, a.topic, a.names), 0)
            for a in town.acts[acts_before:]
        ]
        rows += [
            commit_row(drop[2:], refusal(town, tick, drop))
            for drop in town.drops[drops_before:]
        ]
        resolved = [
            step_model_act(a) for a in town.acts
        ]
        line = {"commits": rows, "catalogues": [], "events": []}
        for name in "ABC":
            entries = town.catalogue(tick, name)
            line["catalogues"].append(" ".join(sorted(map(entry_text, entries[1:]))))
            event, states[name] = step_model.step(
                rules, PEOPLE[name], states[name], tick, resolved, facts, cbor, digest
            )
            line["events"].append("-" if event is None else digest(cbor(event)).hex())
            choice = rng.choices(entries, [WEIGHTS[style][c[0]] for c in entries])[0]
            if choice[0] != "wait":
                kind, target, topic, names = choice
                town.pending.append((tick + d, tick, name, target, kind, topic, names))
        fact = None
        if rng.random() < 0.1:
            fact = [0, tick, SOCIETY, 2, [0, rng.randrange(-5, 5)]]
            facts.append(fact)
        line["fact"] = None if fact is None else fact[4][1]
        ticks.append(line)
    speech_model.check(town)
    return {
        "rules": [w, d, goodbye, quiet, window, cap, fade, memory_max, rel_max],
        "ticks": ticks,
        "states": [
            cbor(step_model.state_record(PEOPLE[name], states[name])).hex()
            for name in "ABC"
        ],
    }


def step_model_act(act):
    return speech_model.Act(
        act.c,
        act.n,
        PEOPLE[act.actor],
        PEOPLE[act.target],
        act.kind,
        topic_code(act.topic),
        named_tick(act.names),
    )


def first_state():
    """From the empty state at Tick 5, one ask of A at Tick 4 that targets R."""
    rules = room(4, 1, 100, 64, 32)
    ask = speech_model.Act(4, 3, PEOPLE["A"], PEOPLE["R"], "ask", 2, None)
    event, state = step_model.step(
        rules, PEOPLE["R"], step_model.empty_state(), 5, [ask], [], cbor, digest
    )
    record = cbor(step_model.state_record(PEOPLE["R"], state))
    return {
        "first_event": cbor(event),
        "first_state": record,
        "first_state_digest": keyed(
            BASE.PROVENANCE_KEY,
            b"PiglorOS.ProviderInput.State.v1\0" + digest(record),
        ),
    }


def content_entry(entry):
    if entry[0] == "wait":
        return [[0, None, None, []], None]
    kind, target, topic, names = entry
    values = [] if names is None else [[0, names[0]]]
    act = [step_model.CODES[kind], PEOPLE[target], None, values]
    return [act, None if topic is None else TOPICS[topic]]


def catalogue_content(entries):
    entities = sorted(
        [PEOPLE[name], 2, f"agent {number}"]
        for number, name in enumerate(("R", "A", "B"), start=1)
    )
    record, _, _ = BASE.content(
        b"PCR1",
        b"PiglorOS.PromptContent.v1\0",
        b"PiglorOS.PromptContent.Section.v1\0",
        [
            [entities, []],
            [],
            [PEOPLE["R"], 0, [], []],
            sorted(map(content_entry, entries), key=cbor),
            [],
        ],
    )
    return record


def catalogue_scene():
    """R between A and B on one topic at d = 1, and its five catalogues."""
    town = speech_model.Town(["R", "A", "B"], ["p"], w=4, d=1, K=10)
    script = {
        (1, "A"): ("ask", "R"),
        (3, "R"): ("accept", "A"),
        (5, "R"): ("leave", "A"),
        (17, "A"): ("greet", "R"),
    }
    output, counts = {}, []
    for tick in range(20):
        town.commit(tick)
        if tick in (1, 3, 5, 7, 19):
            entries = town.catalogue(tick, "R")
            counts.append(len(entries))
            output[f"catalogue_{tick}"] = catalogue_content(entries)
        for name in town.res:
            wanted = script.get((tick, name))
            if wanted:
                choice = next(c for c in town.catalogue(tick, name) if c[:2] == wanted)
                town.pending.append(
                    (tick + town.d, tick, name, choice[1], choice[0], choice[2], choice[3])
                )
    assert counts == [9, 10, 9, 5, 9], counts
    return output


def policy_record():
    """A PAP1: humans and AI, disclosed always, observe and act, version 7."""
    seven = [b"PAP1", 1, 3, 0, 9, True, 7]
    policy_hash = digest(b"PiglorOS.AiParticipationPolicy.v1\0" + cbor(seven))
    return cbor([*seven, policy_hash])


def safety_records():
    """One ASB1 for a scope not granted and one where only wait is left."""

    def blocked(tick, reason, record_hash):
        catalogue = BASE.fill(0x21)
        record = cbor([b"ASB1", 1, PEOPLE["R"], tick, catalogue, reason, record_hash])
        assert len(record) <= 128
        return record

    return {
        "policy": policy_record(),
        "blocked_scope": blocked(9, 1, BASE.fill(0x22)),
        "blocked_only_wait": blocked(10, 4, None),
    }


def labels_record():
    topics = [[1, "weather"], [2, "money"]]
    return {"labels": cbor([topics, [[1, "make a friend"]], [[3, "talk"]]])}


if __name__ == "__main__":
    BASE.self_check()
    vectors = first_state() | catalogue_scene() | safety_records() | labels_record()
    text = json.dumps({name: value.hex() for name, value in vectors.items()}, indent=2, sort_keys=True)
    (HERE / "vectors.json").write_text(text + "\n")
    runs = [trace(*run) for run in RUNS]
    (HERE / "traces.json").write_text(json.dumps(runs, separators=(",", ":")) + "\n")
