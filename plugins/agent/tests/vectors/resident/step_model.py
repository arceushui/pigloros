"""The resident's step as a model, written from the decision text.

It sorts responses into buckets by the act at which they count, which is not how
the plugin computes them, and shares no code with it. Speech acts are the
`Act` tuples of `speech_model`, with entity ids as actor and target.
"""

STARTING = ("greet", "ask", "tell", "offer")
CODES = {
    "greet": 1,
    "ask": 2,
    "tell": 3,
    "offer": 4,
    "accept": 5,
    "refuse": 6,
    "leave": 7,
}
CLOSENESS = {
    "greet": (0, 5),
    "ask": (5, 0),
    "tell": (5, 0),
    "offer": (10, 10),
    "accept": (20, 20),
}


def faded(value, since, tick, fade):
    if fade == 0 or value == 0:
        return value
    magnitude = max(0, abs(value) - (tick - since) // fade)
    return magnitude if value > 0 else -magnitude


def starts(act):
    return act.kind in STARTING and act.names is None


def between(acts, one, other):
    pair = [(one, other), (other, one)]
    return sorted((a for a in acts if (a.actor, a.target) in pair), key=lambda a: a.c)


def goodbye_in(pair, since, until):
    return any(a.kind == "leave" and since <= a.c < until for a in pair)


def crossed(room, x, y):
    return x.kind == y.kind == "greet" and y.names is None and abs(x.c - y.c) <= room["d"]


def speaks_back(room, pair, x, y):
    if y.names is not None or not x.c < y.n <= x.c + room["w"]:
        return False
    earlier = [a for a in pair if a.actor == x.actor and starts(a) and a.c < y.n]
    return bool(earlier) and earlier[-1] == x


def response(room, pair, x):
    for y in pair:
        if y.actor != x.target or y.kind == "leave" or goodbye_in(pair, x.c, y.c):
            continue
        if y.names == x.c or crossed(room, x, y) or speaks_back(room, pair, x, y):
            return y
    return None


def contributions(room, resident, pair):
    """What each act of the pair adds to the resident's trust and affinity."""
    added = {}

    def add(act, value):
        held = added.get(act, (0, 0))
        added[act] = (held[0] + value[0], held[1] + value[1])

    for act in pair:
        if act.kind == "accept" or (act.kind == "greet" and act.names is not None):
            add(act, CLOSENESS[act.kind])
        if act.kind == "refuse" and act.target == resident:
            named = [a for a in pair if a.actor == act.target and a.c == act.names]
            if named and named[0].kind == "offer":
                add(act, (0, -10))
    for x in pair:
        if not starts(x):
            continue
        y = response(room, pair, x)
        if y is None or y.kind == "refuse":
            continue
        counted = y
        if crossed(room, x, y):
            counted = max(x, y, key=lambda a: (a.c, a.actor == resident))
        add(counted, CLOSENESS[x.kind])
    return added


def observed(act):
    values = [] if act.topic is None else [[2, act.topic]]
    if act.names is not None:
        values.append([0, act.names])
    return [1, act.c, act.actor, [CODES[act.kind], act.target, None, values], None]


def matches(trigger, seen):
    event, code, role, topic = trigger
    return (event, code, role) == seen[:3] and topic in (None, seen[3])


def empty_state():
    return {"horizon": None, "memory": {}, "goals": {}, "rel": {}}


def state_record(resident, state):
    return [
        b"RSS1",
        1,
        resident,
        state["horizon"],
        [state["memory"][key] for key in sorted(state["memory"])],
        [[code, state["goals"][code]] for code in sorted(state["goals"])],
        [[entity, *state["rel"][entity]] for entity in sorted(state["rel"])],
    ]


def step(room, resident, state, tick, acts, facts, cbor, digest):
    """The step at `tick`: the RST1 Event and the new state, or (None, state)."""
    horizon = state["horizon"]
    if horizon is None:
        horizon = tick - 1 - room["w"]
    known = [a for a in acts if resident in (a.actor, a.target) and a.c < tick]
    inputs = [(a.c, a.actor, digest(cbor(observed(a))), a) for a in known if a.c > horizon]
    inputs += [
        (f[1], f[2], digest(cbor(f)), f) for f in facts if horizon < f[1] < tick
    ]
    assigned = []
    if state["horizon"] is None and not state["goals"]:
        prefix = b"PiglorOS.ResidentGoalAssignment.v1\0" + resident
        ranked = sorted(
            room["goal_rules"],
            key=lambda rule: digest(prefix + rule[0].to_bytes(2, "big")),
        )
        assigned = [rule[0] for rule in ranked[: room["goals_max"]]]
    if not inputs and not assigned:
        return None, state

    memory = dict(state["memory"])
    goals = dict(state["goals"]) | {code: 0 for code in assigned}
    rel = dict(state["rel"])
    for item_tick, _, _, item in sorted(inputs, key=lambda i: i[:3]):
        if isinstance(item, list):
            _, _, entity, kind, value = item
            if entity in room["persons"]:
                continue
            role = "target" if entity == resident else "observer"
            seen = ("fact", kind, role, None)
            values = [[3, entity], value]
            other = None
        else:
            other = item.target if item.actor == resident else item.actor
            if other in room["persons"]:
                continue
            role = "actor" if item.actor == resident else "target"
            seen = ("act", CODES[item.kind], role, item.topic)
            values = [[3, item.actor], [3, item.target]]
            if item.topic is not None:
                values.append([2, item.topic])
        for code, trigger, salience, reinforce in sorted(room["memory_rules"]):
            if matches(trigger, seen):
                key = cbor([code, values])
                if key in memory:
                    salience = min(memory[key][2] + reinforce, 1 << 30)
                memory[key] = [code, values, salience, item_tick]
        for code, progress, target in room["goal_rules"]:
            for trigger, delta in progress:
                if code in goals and matches(trigger, seen):
                    goals[code] = min(goals[code] + delta, target)
        if other is None:
            continue
        familiarity, trust, affinity, heard, exchanged = rel.get(
            other, [0, 0, 0, item_tick, None]
        )
        gained = 0 if item.kind == "leave" else 10
        familiarity = min(faded(familiarity, heard, item_tick, room["fade"]) + gained, 1000)
        brought = contributions(room, resident, between(known, resident, other)).get(
            item, (0, 0)
        )
        if brought != (0, 0):
            since = item_tick if exchanged is None else exchanged
            trust, affinity = (
                max(-1000, min(1000, faded(value, since, item_tick, room["fade"]) + more))
                for value, more in zip((trust, affinity), brought)
            )
            exchanged = item_tick
        rel[other] = [familiarity, trust, affinity, item_tick, exchanged]

    def place(entry):
        score = (entry[2] << 32) | (entry[3] & 0xFFFFFFFF)
        return (-score, digest(cbor(entry[:2])))

    before = state["memory"]
    changed = [memory[key] for key in memory if memory[key] != before.get(key)]
    kept = dict(before)
    for entry in sorted(changed, key=place)[:16]:
        kept[cbor(entry[:2])] = entry
    kept = {
        cbor(entry[:2]): entry
        for entry in sorted(kept.values(), key=place)[: room["memory_max"]]
    }

    def rank(entity):
        familiarity, trust, affinity, heard, exchanged = rel[entity]
        since = heard if exchanged is None else exchanged
        closeness = abs(faded(trust, since, tick, room["fade"])) + abs(
            faded(affinity, since, tick, room["fade"])
        )
        return (-closeness, -faded(familiarity, heard, tick, room["fade"]), entity)

    rel = {entity: rel[entity] for entity in sorted(rel, key=rank)[: room["rel_max"]]}
    memory_ops = [[1, *before[key][:2]] for key in sorted(before) if key not in kept]
    memory_ops += [[0, kept[key]] for key in sorted(kept) if kept[key] != before.get(key)]
    goal_ops = [
        [code, goals[code]]
        for code in sorted(goals)
        if goals[code] != state["goals"].get(code)
    ]
    rel_ops = [[entity] for entity in sorted(state["rel"]) if entity not in rel]
    rel_ops += [
        [entity, *rel[entity]]
        for entity in sorted(rel)
        if rel[entity] != state["rel"].get(entity)
    ]
    event = [b"RST1", 1, resident, tick, tick - 1, memory_ops, goal_ops, rel_ops]
    after = {"horizon": tick - 1, "memory": kept, "goals": goals, "rel": rel}
    return event, after
