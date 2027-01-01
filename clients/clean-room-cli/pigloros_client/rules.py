"""What the contract refuses although a request has the published shape.

Each rule is stated in contract/README.md (or x-pigloros-limits), and only what
the request itself shows is judged: nothing here depends on the host's state.
Several rules describe what v1 does not serve yet; they go when the contract does.
"""
from .errors import UsageError

LABEL_BYTES = 128  # label_bytes: the schemas count characters, the limit counts bytes
PLUGINS = ("gateway-world-actions", "society-area-a", "society-area-b", "society-area-c")
RETAINED = ("public-record", "aggregate", "structural-audit-metadata")
MEASURED = {"world.body.v1": ("pos_x", "pos_y", "pos_z", "vel_lin_x", "vel_lin_y", "vel_lin_z")}
NOT_YET = ("replicates", "reissue_content_mode", "min_complete")


def refuse(why):
    raise UsageError("not sent: " + why)


def check(schema, body):
    """body already has the shape of the schema."""
    _text(body)
    rule = RULES.get(schema)
    if rule:
        rule(body)


def _text(value):
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            refuse("a text is not valid UTF-8, so it cannot be sent as JSON")
    elif isinstance(value, dict):
        for name, item in value.items():
            _text(name)
            _text(item)
    elif isinstance(value, list):
        for item in value:
            _text(item)


def _label(text):
    if len(text.encode("utf-8")) > LABEL_BYTES:
        refuse("a label or rationale is longer than %d bytes of UTF-8" % LABEL_BYTES)


def _room(body):
    for plugin in body["descriptor"]["plugins"]:
        if plugin["plugin_id"] not in PLUGINS or plugin["version"] != "0.1.0":
            refuse("a room may name only the Plugins the Gateway ships (%s), each 0.1.0" % ", ".join(PLUGINS))


def _options(body):
    for option in body["options"]:
        _label(option["label"])


def _preview(body):
    if body["profile_id"] == "replay-v1":
        refuse("a Decision Preview is never served under replay-v1; use a deterministic profile")


def _action(body):
    payload = body["payload"]
    if body["entity_id"] != payload["actor_entity_id"]:
        refuse("entity_id and payload.actor_entity_id must be the same")
    if any(type(number) is int for number in payload["params"]):
        refuse("payload.params must be written as decimal numbers, such as 1.0, not 1")


def _profile(name):
    if name == "replay-v1" or name.startswith("live-"):
        refuse("a Fork or ensemble accepts only a deterministic profile, not replay-v1 or a live one")


def _interventions(items, cut, horizon):
    for item in items:
        if "rationale" in item:
            _label(item["rationale"])
    ticks = [item["effective_tick"] for item in items]
    expected, last = 0, None
    for item in items:
        tick = item["effective_tick"]
        expected = expected + 1 if tick == last else 0
        if (last is not None and tick < last) or item["ordinal"] != expected:
            refuse("Interventions must be listed by effective_tick, with ordinal counting from 0 within each Tick")
        last = tick
    # The cut Tick lies between 0 and parent_cut.seq, and the Fork's Ticks follow it.
    if ticks and (ticks[0] < 1 or ticks[-1] - ticks[0] >= horizon or ticks[-1] > cut + horizon):
        refuse("an effective_tick lies outside the Fork's Ticks, which are the horizon_ticks Ticks after the cut")


def _fork(body):
    _profile(body["profile_id"])
    _label(body["label"])
    _interventions(body["interventions"], body["parent_cut"]["seq"], body["horizon_ticks"])


def _ensemble(body):
    _profile(body["profile_id"])
    conditions = body["conditions"]
    for condition in conditions:
        _label(condition["label"])
        if not condition["interventions"]:
            refuse("every condition needs an Intervention: control conditions are not run yet")
        if any(name in condition for name in NOT_YET):
            refuse("%s are not run yet, even with their default values: leave them out" % ", ".join(NOT_YET))
        _interventions(condition["interventions"], body["parent_cut"]["seq"], body["horizon_ticks"])
    if len(conditions) < 2:
        refuse("an ensemble needs at least 2 conditions")
    if not any(c["condition"] == "adversarial" for c in conditions):
        refuse("an ensemble needs an adversarial condition")
    for measure in body["measures"]:
        if measure["field"] not in MEASURED.get(measure["state_schema_id"], ()):
            refuse("only these can be measured: state_schema_id world.body.v1 with field %s"
                   % ", ".join(MEASURED["world.body.v1"]))


def _replay(body):
    if (body["reproducibility_class"], body["profile_id"]) != ("recorded-replay", "replay-v1"):
        refuse("a Replay is served only as recorded-replay with the profile replay-v1")


def _erasure(body):
    if body["scope"] in RETAINED:
        refuse("%s data is always retained, so it cannot be erased; only private-subject-data and "
               "consented-shared-data can" % body["scope"])


RULES = {
    "CreateScenarioRoomRequest": _room,
    "DeriveScenarioRoomRevisionRequest": _room,
    "CreateOptionSpecRequest": _options,
    "CreateDecisionPreviewRequest": _preview,
    "ActionRequest": _action,
    "SimulatedActionRequest": _action,
    "CreateForkRequest": _fork,
    "CreateEnsembleRequest": _ensemble,
    "CreateReplayRequest": _replay,
    "ErasureRequest": _erasure,
}
