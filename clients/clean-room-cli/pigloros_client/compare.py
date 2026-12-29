"""Compare two Forks Tick by Tick (README "Society areas")."""
from .errors import ClientError, EXIT_BAD_ANSWER, EXIT_UNFINISHED, EXIT_USAGE

AREAS = ["society.signal.area_a", "society.signal.area_b", "society.signal.area_c"]


def read_fork(client, fork_id):
    return client.call("getFork", {"fork_id": fork_id}, expect={"id": fork_id}).data


def fork_ticks(client, fork):
    """[(tick, [a, b, c])] of a complete Fork.

    Events carry no Tick number and seq skips, so the n-th group of three area
    Events after the cut is the n-th Tick.
    """
    if fork["state"] != "complete":
        raise ClientError("Fork %s is %s, not complete: nothing to compare" % (fork["id"], fork["state"]),
                          EXIT_UNFINISHED)
    cut, horizon = fork["parent_cut"]["seq"], fork["horizon_ticks"]
    values = []
    for page in client.events(fork["timeline_id"], cut + 1):
        for event in page["events"]:
            if event["event_type"] not in AREAS or event["seq"] <= cut:
                continue
            payload = event.get("payload")
            value = payload.get("value") if isinstance(payload, dict) else None
            if (event["event_type"] != AREAS[len(values) % 3] or isinstance(value, bool)
                    or not isinstance(value, (int, float))):
                raise ClientError("the Fork's area Events are not in the published form", EXIT_BAD_ANSWER)
            values.append(value)
        if len(values) > 3 * horizon:
            raise ClientError("the Fork has more area Events than its horizon allows", EXIT_BAD_ANSWER)
    if page["next_from_seq"] is not None:
        raise ClientError("the Fork Timeline is too large to read in one run: not compared", EXIT_UNFINISHED)
    if len(values) != 3 * horizon:
        raise ClientError("the Fork lists %d of %d area Events: incomplete, not compared"
                          % (len(values), 3 * horizon), EXIT_UNFINISHED)
    last = fork["recomputed_through_tick"]
    return [(last - horizon + 1 + i, values[3 * i:3 * i + 3]) for i in range(horizon)]


def compare(client, ordinary_id, adversarial_id):
    a, b = read_fork(client, ordinary_id), read_fork(client, adversarial_id)
    if (a["parent_cut"], a["horizon_ticks"]) != (b["parent_cut"], b["horizon_ticks"]):
        raise ClientError("the two Forks do not share a parent cut and horizon", EXIT_USAGE)
    ticks = []
    for (tick, x), (tick_b, y) in zip(fork_ticks(client, a), fork_ticks(client, b)):
        if tick != tick_b:
            raise ClientError("the two Forks number their Ticks differently", EXIT_BAD_ANSWER)
        ticks.append({"tick": tick,
                      "ordinary": dict(zip("abc", x)),
                      "adversarial": dict(zip("abc", y)),
                      "difference": {n: q - p for n, p, q in zip("abc", x, y)}})
    keep = ("id", "label", "tier", "counterfactual_claim", "replay_claim", "people_after_cut")
    return {"ordinary": {k: a[k] for k in keep},
            "adversarial": {k: b[k] for k in keep},
            "parent_cut": a["parent_cut"], "horizon_ticks": a["horizon_ticks"],
            "ticks": ticks, "calibration": {"status": "unavailable"},
            "meaning": "Values are simulated signals without a unit, not measurements or predictions."}
