"""Input that would make a request the contract cannot accept is refused before anything is sent."""
import copy

from .stub import StubCase, example
from .test_commands import BODY, PREVIEW, TIMELINE

ACTOR = "01JC0GATEWAYF1XTVREACT0R00"


def sent(name):
    return copy.deepcopy(example(name)["request"]["body"])


class Refused(StubCase):
    def refused(self, why, *argv):
        result = self.run_cli(*argv)
        self.assertEqual(result.code, 2, result.err)
        self.assertIn(why, result.err)
        self.assertEqual(self.stub.requests, [])

    def refused_file(self, why, argv, name, change):
        body = sent(name)
        change(body)
        self.refused(why, *argv, "--file", self.file("body.json", body))

    def test_options(self):
        events = ["timeline", "events", TIMELINE]
        projection = ["timeline", "projection", TIMELINE]
        self.refused("--name", "timeline", "create")
        for command in (events, projection):
            for limit in ("0", "101"):
                self.refused("from 1 to 100", *command, "--limit", limit)
            self.refused("not a cursor", *command, "--cursor", "")
        self.refused("not a cursor", *events, "--cursor", "abc")
        self.refused("not a cursor", "export", "get", PREVIEW, "--cursor", "x" * 513)
        self.refused("not a cursor", "preview", "evidence", PREVIEW, "--ensemble", PREVIEW,
                     "--knowledge-cursor", "a b")
        self.refused("from 0 to 1023", "export", "member", PREVIEW, "1024")
        self.refused("entity_id", "timeline", "signal", TIMELINE, "--entity", PREVIEW,
                     "--dimension", "trust", "--value", "1")
        for scope in ("public-record", "aggregate", "structural-audit-metadata"):
            self.refused("always retained", "erasure", "request", "--scope", scope, "--impact-acknowledged")
        ref = "%s:1:%s" % (PREVIEW, "0" * 64)
        self.refused("replay-v1", "preview", "create", "--room", ref, "--preference", ref,
                     "--option-spec", ref, "--profile", "replay-v1")
        replay = ["replay", "create", "--export", PREVIEW, "--timeline", TIMELINE, "--manifest-digest", "0" * 64]
        self.refused("recorded-replay", *replay, "--class", "profile-recomputation")
        self.refused("recorded-replay", *replay, "--profile", "deterministic-local-v1")
        self.refused("UTF-8", "timeline", "create", "--name", "\udcff")

    def test_largest_values_are_sent(self):
        self.run_cli("timeline", "events", TIMELINE, "--limit", "100")
        self.run_cli("export", "member", PREVIEW, "1023")
        self.assertEqual(len(self.stub.sent("listEvents")), 1)
        self.assertEqual(len(self.stub.sent("getExportMember")), 1)

    def test_action_files(self):
        argv = ["action", "timeline", TIMELINE]
        self.refused_file("same", argv, "positive-submit-action",
                          lambda b: b["payload"].update(actor_entity_id=PREVIEW))
        self.refused_file("decimal", argv, "positive-submit-action", lambda b: b["payload"].update(params=[1, 0.5]))

    def test_room_and_option_files(self):
        plugins = lambda b: b["descriptor"]["plugins"][0]
        for change in ({"plugin_id": "other"}, {"version": "0.2.0"}):
            self.refused_file("Plugins", ["room", "create"], "scenario-room-create",
                              lambda b: plugins(b).update(change))
        spec = {"schema_version": 1, "options": [{"key": "a", "label": "é" * 65, "tags": []},
                                                 {"key": "b", "label": "b", "tags": []}]}
        self.refused("128 bytes", "option-spec", "create", "--file", self.file("o.json", spec))

    def test_fork_options_and_files(self):
        inline = ["fork", "create", "--preview", PREVIEW, "--timeline", TIMELINE, "--seq", "3", "--horizon", "10",
                  "--label", "x", "--target", BODY]
        self.refused("deterministic", *inline, "--profile", "replay-v1", "--set", "signal_a=1@4")
        self.refused("effective_tick", *inline, "--profile", "deterministic-local-v1", "--set", "signal_a=1@0")
        self.refused("effective_tick", *inline, "--profile", "deterministic-local-v1", "--set", "signal_a=1@14")
        self.refused("effective_tick", *inline, "--profile", "deterministic-local-v1",
                     "--set", "signal_a=1@1", "--set", "signal_b=1@11")
        argv = ["fork", "create", "--preview", PREVIEW]
        for why, change in (("ordinal", lambda b: b["interventions"][1].update(ordinal=2)),
                            ("ordinal", lambda b: b["interventions"].reverse()),
                            ("128 bytes", lambda b: b["interventions"][0].update(rationale="é" * 65))):
            self.refused_file(why, argv, "fork-admitted", change)

    def test_ensemble_files(self):
        def measure(**other):
            return dict({"state_schema_id": "world.body.v1", "entity_id": BODY, "field": "pos_x"}, **other)

        argv = ["ensemble", "create", "--preview", PREVIEW]
        for why, change in (
                ("control", lambda b: b["conditions"][0].update(interventions=[])),
                ("replicates", lambda b: b["conditions"][0].update(replicates=1)),
                ("replicates", lambda b: b["conditions"][0].update(reissue_content_mode="recorded")),
                ("at least 2", lambda b: b["conditions"].pop(0)),
                ("adversarial", lambda b: b["conditions"][1].update(condition="ordinary")),
                ("measured", lambda b: b.update(measures=[measure(field="mass")])),
                ("measured", lambda b: b.update(measures=[measure(state_schema_id="other.v1")])),
                ("deterministic", lambda b: b.update(profile_id="live-local-v1"))):
            self.refused_file(why, argv, "ensemble-admitted", change)
        body = dict(sent("ensemble-admitted"), measures=[measure()])
        result = self.run_cli(*argv, "--file", self.file("ok.json", body))
        self.assertEqual(result.code, 0, result.err)
