// Writing Scenario Rooms, Preferences and OptionSpecs.

import { append, field, form, h, replace, rows, select } from "../dom.js";
import { requests } from "../gateway.js";
import {
  change,
  chosenThing,
  contextFailure,
  done,
  fromMicro,
  micro,
  readThing,
  thingKey,
  thingSelect,
  turns,
  whole,
} from "./shared.js";

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const SOCIETY_TRUST = "0.6";

// A new ULID, for a society that takes part in a room.
function newUlid() {
  let time = Date.now();
  let head = "";
  for (let place = 0; place < 10; place += 1) {
    head = CROCKFORD[time % 32] + head;
    time = Math.floor(time / 32);
  }
  const tail = [...crypto.getRandomValues(new Uint8Array(16))].map((byte) => CROCKFORD[byte % 32]);
  return head + tail.join("");
}

function newSeed() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

const text = (value = "") => h("input", { type: "text", value: String(value) });

// A choice of an earlier revision to start from; choosing one reads it into the form.
function startFrom(ctx, kind, empty, request, fill, place) {
  const chooser = thingSelect(ctx, kind, empty);
  const turn = turns(ctx);
  chooser.addEventListener("change", async () => {
    const current = turn();
    const thing = chosenThing(ctx, kind, chooser);
    replace(place);
    if (thing) {
      const read = await readThing(ctx, kind, thing, request(thing.id, thing.revision), place, current);
      if (read && current()) {
        fill(read);
      }
    }
  });
  return chooser;
}

function saved(ctx, chooser, data, status) {
  chooser.value = thingKey(data);
  done(status, "complete", `Saved as revision ${data.revision} of ${data.id}.`);
}

function roomForm(ctx) {
  const context = ctx.context();
  const plugins = context?.admitted_plugins ?? [];
  const tick = text(100);
  const ticks = text(600);
  const seed = text(newSeed());
  const scheduler = text(0);
  const intervention = text(1);
  const chosenPlugins = rows("plugin", [["plugin_id", "Plugin id"], ["version", "Version"]], plugins, 32);
  const nudges = plugins.some((plugin) => plugin.plugin_id === "gateway-world-actions")
    ? [{ rule_id: "gateway-world-actions.nudge.scale", value: "0.25" }]
    : [];
  const rules = rows("rule", [["rule_id", "Rule id"], ["value", "Value"]], nudges, 64);
  const participants = rows(
    "participant",
    [["entity_id", "Entity id"], ["kind", "Kind (persona, agent, society or world-body)"]],
    [{ entity_id: ctx.actor, kind: "persona" }],
    64,
  );
  const conditions = rows(
    "initial condition",
    [["entity_id", "Entity id"], ["dimension", "Dimension"], ["value", "Value"]],
    [],
    64,
  );
  const granted = ctx.session().consents.filter((consent) => consent.state === "granted");
  granted.sort((left, right) => Number(left.export_permitted) - Number(right.export_permitted));
  const consent = select(
    granted.map(({ consent_ref, export_permitted }) => [
      consent_ref,
      `${consent_ref} (${export_permitted ? "allows export" : "no export"})`,
    ]),
  );
  const read = h("div", {});
  const source = startFrom(
    ctx,
    "room",
    "Nothing: a new Scenario Room",
    requests.room,
    ({ descriptor }) => {
      tick.value = descriptor.tick_duration_ms;
      ticks.value = descriptor.max_ticks;
      seed.value = descriptor.scheduler_seed;
      scheduler.value = descriptor.scheduler_policy;
      intervention.value = descriptor.intervention_policy;
      chosenPlugins.set(descriptor.plugins);
      rules.set(descriptor.rules.map((rule) => ({ rule_id: rule.rule_id, value: fromMicro(rule.value_micro) })));
      participants.set(descriptor.participants);
      conditions.set(
        descriptor.initial_conditions.map((each) => ({ ...each, value: fromMicro(each.value_micro) })),
      );
    },
    read,
  );
  // A room that starts from nothing gets its own seed.
  source.addEventListener("change", () => {
    if (source.value === "") {
      seed.value = newSeed();
    }
  });
  const addSociety = () => {
    const society = newUlid();
    participants.set([...participants.read(), { entity_id: society, kind: "society" }]);
    conditions.set([...conditions.read(), { entity_id: society, dimension: "trust", value: SOCIETY_TRUST }]);
  };
  const addBody = (body) => () =>
    participants.set([...participants.read(), { entity_id: body, kind: "world-body" }]);

  return form(
    "Scenario Room",
    "Save Scenario Room",
    async (status) => {
      const descriptor = {
        schema_version: 1,
        tick_duration_ms: Number(whole(tick.value.trim(), "Tick length")),
        max_ticks: Number(whole(ticks.value.trim(), "Number of Ticks")),
        scheduler_seed: seed.value.trim(),
        scheduler_policy: Number(whole(scheduler.value.trim(), "Scheduler policy")),
        intervention_policy: Number(whole(intervention.value.trim(), "Intervention policy")),
        plugins: chosenPlugins.read(),
        rules: rules.read().map((rule) => ({ rule_id: rule.rule_id, value_micro: micro(rule.value, "A rule value") })),
        participants: participants.read(),
        initial_conditions: conditions.read().map(({ entity_id, dimension, value }) => ({
          entity_id,
          dimension,
          value_micro: micro(value, "An initial value"),
        })),
        governance_ref: context?.governance_record_id,
        privacy_export_ref: consent.value,
      };
      const from = chosenThing(ctx, "room", source);
      const spec = from
        ? requests.deriveRoom(from.id, from.revision, descriptor)
        : requests.createRoom(descriptor);
      const room = await change(ctx, spec, "Save a Scenario Room", status);
      if (room) {
        source.value = thingKey(room);
        done(
          status,
          "committed",
          `Saved as revision ${room.revision} of ${room.id}, Event ${room.commit.seq} of its Timeline.`,
        );
      }
    },
    field("Start from", source),
    read,
    field("Tick length in milliseconds", tick),
    field("Number of Ticks", ticks),
    field("Scheduler seed", seed, "64 hexadecimal digits. The same seed replays the same order."),
    field("Scheduler policy", scheduler),
    field("Intervention policy", intervention),
    h("h4", {}, "Plugins"),
    chosenPlugins.element,
    h("h4", {}, "Rules"),
    rules.element,
    h("h4", {}, "Participants"),
    participants.element,
    h("button", { type: "button", class: "quiet", onclick: addSociety }, "Add a society with a trust value"),
    (context?.world_bodies ?? []).map((body) =>
      h("button", { type: "button", class: "quiet", onclick: addBody(body) }, `Add world body ${body}`),
    ),
    h("h4", {}, "Initial conditions"),
    conditions.element,
    field("Consent the room names", consent),
    h(
      "p",
      { class: "hint" },
      context === null
        ? "The governance record of this host is not known yet."
        : context.governance_record_id
          ? `Governance record of this host: ${context.governance_record_id}`
          : "This host named no governance record, so it will refuse a room.",
    ),
  );
}

function preferenceForm(ctx) {
  const weights = rows("weight", [["dimension", "Dimension"], ["weight", "Weight, from -1 to 1"]], [{}, {}], 64);
  const read = h("div", {});
  const source = startFrom(
    ctx,
    "preference",
    "Nothing: a new Preference",
    requests.preference,
    (preference) =>
      weights.set(
        preference.weights.map((each) => ({ dimension: each.dimension, weight: fromMicro(each.weight_micro) })),
      ),
    read,
  );
  return form(
    "Preference",
    "Save Preference",
    async (status) => {
      const from = chosenThing(ctx, "preference", source);
      const value = {
        schema_version: 1,
        weights: weights.read().map(({ dimension, weight }) => ({
          dimension,
          weight_micro: micro(weight, "A weight"),
        })),
        ...(from && { parent: { id: from.id, revision: from.revision } }),
      };
      const preference = await change(ctx, requests.createPreference(value), "Save a Preference", status);
      if (preference) {
        saved(ctx, source, preference, status);
      }
    },
    field("Start from", source),
    read,
    weights.element,
  );
}

function optionForm(ctx) {
  const options = rows(
    "option",
    [["key", "Key"], ["label", "Label"], ["tags", "Tags, separated by commas"], ["lean", "Lean hint (optional)"]],
    [{}, {}],
  );
  const read = h("div", {});
  // Coordinates are not edited here, so a derived revision keeps those it had.
  let places = new Map();
  const source = startFrom(
    ctx,
    "option-spec",
    "Nothing: a new OptionSpec",
    requests.optionSpec,
    (spec) => {
      places = new Map(spec.options.map((option) => [option.key, option.coordinates]));
      options.set(
        spec.options.map((option) => ({
          key: option.key,
          label: option.label,
          tags: option.tags.join(", "),
          lean: option.lean_hint_micro === undefined ? "" : fromMicro(option.lean_hint_micro),
        })),
      );
    },
    read,
  );
  return form(
    "OptionSpec",
    "Save OptionSpec",
    async (status) => {
      const from = chosenThing(ctx, "option-spec", source);
      const value = {
        schema_version: 1,
        options: options.read().map(({ key, label, tags, lean }) => ({
          key,
          label,
          tags: tags.split(",").map((tag) => tag.trim()).filter(Boolean),
          ...(lean !== "" && { lean_hint_micro: micro(lean, "A lean hint") }),
          ...(from && places.get(key) && { coordinates: places.get(key) }),
        })),
        ...(from && { parent: { id: from.id, revision: from.revision } }),
      };
      const spec = await change(ctx, requests.createOptionSpec(value), "Save an OptionSpec", status);
      if (spec) {
        saved(ctx, source, spec, status);
      }
    },
    field("Start from", source),
    read,
    options.element,
  );
}

export function render(root, ctx) {
  append(
    root,
    h("h2", { tabindex: "-1" }, "Author"),
    h("p", {}, "Each save makes a new revision. An earlier revision never changes."),
    contextFailure(ctx),
    roomForm(ctx),
    preferenceForm(ctx),
    optionForm(ctx),
  );
}
