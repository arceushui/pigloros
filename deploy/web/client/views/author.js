// Writing Scenario Rooms, Preferences and OptionSpecs, or pre-filling them from curated starter worlds.

import { append, field, form, h, replace, rows, select } from "../dom.js";
import { requests } from "../gateway.js";
import { bindTemplate } from "../starter-worlds/bind.js";
import { listGallery, parseAndVerifyTemplate } from "../starter-worlds/templates.js";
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
const CALIBRATION_DISCLOSURE =
  "Example template only — not real-world predictive truth. Starter templates never author calibration claims; Calibration Reports are derived by the host only from resolved predictions.";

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
  return {
    element: chooser,
    reset() {
      // Advance the turn counter so any in-flight earlier revision read is ignored.
      turn();
      chooser.value = "";
      replace(place);
    },
  };
}

function saved(ctx, chooser, data, status) {
  chooser.value = thingKey(data);
  done(status, "complete", `Saved as revision ${data.revision} of ${data.id}.`);
}

function provenanceBadge(kind) {
  return h("span", { class: "badge", "data-provenance": kind }, kind);
}

function starterWorldSection(ctx, forms) {
  let gallery;
  try {
    gallery = listGallery();
  } catch (error) {
    return h(
      "section",
      { class: "starter-worlds", "aria-label": "Curated starter worlds" },
      h("h3", {}, "Curated starter worlds"),
      h("p", { role: "alert", class: "problem" }, error.message),
    );
  }

  const chooser = select(gallery.map((entry) => [entry.template_id, entry.title]));
  const details = h("div", { class: "starter-details" });
  const status = h("div", { class: "status", role: "status" });

  const selectedEntry = () => gallery.find((entry) => entry.template_id === chooser.value) ?? gallery[0];

  const renderDetails = () => {
    const entry = selectedEntry();
    replace(
      details,
      h("p", {}, provenanceBadge(entry.source_kind), " ", entry.summary),
      h("p", { class: "hint" }, `Required Plugins: ${entry.required_plugins.join(", ")}`),
      h("p", { class: "hint digest" }, `Verified template digest: ${entry.template_digest}`),
      h("p", { class: "hint" }, CALIBRATION_DISCLOSURE),
    );
  };
  chooser.addEventListener("change", () => {
    replace(status);
    renderDetails();
  });
  renderDetails();

  const loadSelected = () => {
    const entry = selectedEntry();
    try {
      const verified = parseAndVerifyTemplate(entry.rawJson);
      const bundle = bindTemplate(verified, ctx.session(), ctx.context(), {
        actorEntityId: ctx.actor,
      });
      forms.room.fill(bundle.scenario_room_draft.descriptor, true);
      forms.preference.fill(bundle.preference_draft, true);
      forms.option.fill(bundle.option_spec_drafts[0], true);
      replace(
        status,
        h(
          "p",
          { class: "state-line" },
          provenanceBadge(bundle.source_kind),
          ` Loaded "${entry.title}" into the forms below. Nothing has been saved yet: review or edit the fields and save each form.`,
        ),
        h("p", { class: "hint digest" }, `Template digest: ${bundle.template_digest}`),
      );
    } catch (error) {
      replace(
        status,
        h("p", { role: "alert", class: "problem" }, h("span", { "aria-hidden": "true" }, "⚠ "), error.message),
      );
    }
  };

  return h(
    "section",
    { class: "starter-worlds", "aria-label": "Curated starter worlds" },
    h("h3", {}, "Curated starter worlds"),
    h(
      "p",
      {},
      "Start from an offline multi-tick society template. Loading fills the forms below without saving until you choose Save.",
    ),
    field("Starter world", chooser),
    details,
    h("button", { type: "button", onclick: loadSelected }, "Load starter world"),
    status,
  );
}

function roomForm(ctx) {
  const context = ctx.context();
  const plugins = context?.admitted_plugins ?? [];
  const tick = text(100);
  const ticks = text(600);
  const seed = text(newSeed());
  const scheduler = text(0);
  const intervention = text(1);
  // A Fork cannot run a room that names the agent Plugin, so a new room starts without it.
  const runnable = plugins.filter((plugin) => plugin.plugin_id !== "agent");
  const chosenPlugins = rows("plugin", [["plugin_id", "Plugin id"], ["version", "Version"]], runnable, 32);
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
  const fill = (descriptor, resetSource = false) => {
    if (resetSource) {
      source.reset();
    }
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
    if (
      descriptor.privacy_export_ref &&
      [...consent.options].some((option) => option.value === descriptor.privacy_export_ref)
    ) {
      consent.value = descriptor.privacy_export_ref;
    }
  };
  const source = startFrom(
    ctx,
    "room",
    "Nothing: a new Scenario Room",
    requests.room,
    ({ descriptor }) => fill(descriptor),
    read,
  );
  // A room that starts from nothing gets its own seed.
  source.element.addEventListener("change", () => {
    if (source.element.value === "") {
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

  const element = form(
    "Scenario Room",
    "Save Scenario Room",
    async (status) => {
      if (!context?.governance_record_id) {
        throw new Error("A Scenario Room cannot be saved without the governance record of this host.");
      }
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
        governance_ref: context.governance_record_id,
        privacy_export_ref: consent.value,
      };
      const from = chosenThing(ctx, "room", source.element);
      const spec = from
        ? requests.deriveRoom(from.id, from.revision, descriptor)
        : requests.createRoom(descriptor);
      const room = await change(ctx, spec, "Save a Scenario Room", status);
      if (room) {
        source.element.value = thingKey(room);
        done(
          status,
          "committed",
          `Saved as revision ${room.revision} of ${room.id}, Event ${room.commit.seq} of its Timeline.`,
        );
      }
    },
    field("Start from", source.element),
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
          : "This host named no governance record, so a room cannot be saved.",
    ),
  );
  return { element, fill };
}

function preferenceForm(ctx) {
  const weights = rows("weight", [["dimension", "Dimension"], ["weight", "Weight, from -1 to 1"]], [{}, {}], 64);
  const read = h("div", {});
  const fill = (preference, resetSource = false) => {
    if (resetSource) {
      source.reset();
    }
    weights.set(
      preference.weights.map((each) => ({ dimension: each.dimension, weight: fromMicro(each.weight_micro) })),
    );
  };
  const source = startFrom(
    ctx,
    "preference",
    "Nothing: a new Preference",
    requests.preference,
    fill,
    read,
  );
  const element = form(
    "Preference",
    "Save Preference",
    async (status) => {
      const from = chosenThing(ctx, "preference", source.element);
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
        saved(ctx, source.element, preference, status);
      }
    },
    field("Start from", source.element),
    read,
    weights.element,
  );
  return { element, fill };
}

function optionForm(ctx) {
  const options = rows(
    "option",
    [["key", "Key"], ["label", "Label"], ["tags", "Tags, separated by commas"], ["lean", "Lean hint (optional)"]],
    [{}, {}],
  );
  const read = h("div", {});
  // Coordinates are not edited here, so a derived revision or starter world keeps those it had.
  let places = new Map();
  const fill = (spec, resetSource = false) => {
    if (resetSource) {
      source.reset();
    }
    places = new Map(spec.options.map((option) => [option.key, option.coordinates]));
    options.set(
      spec.options.map((option) => ({
        key: option.key,
        label: option.label,
        tags: option.tags.join(", "),
        lean: option.lean_hint_micro === undefined ? "" : fromMicro(option.lean_hint_micro),
      })),
    );
  };
  const source = startFrom(
    ctx,
    "option-spec",
    "Nothing: a new OptionSpec",
    requests.optionSpec,
    fill,
    read,
  );
  source.element.addEventListener("change", () => {
    if (source.element.value === "") {
      places = new Map();
    }
  });
  const element = form(
    "OptionSpec",
    "Save OptionSpec",
    async (status) => {
      const from = chosenThing(ctx, "option-spec", source.element);
      const value = {
        schema_version: 1,
        options: options.read().map(({ key, label, tags, lean }) => ({
          key,
          label,
          tags: tags.split(",").map((tag) => tag.trim()).filter(Boolean),
          ...(lean !== "" && { lean_hint_micro: micro(lean, "A lean hint") }),
          ...(places.get(key) && { coordinates: places.get(key) }),
        })),
        ...(from && { parent: { id: from.id, revision: from.revision } }),
      };
      const spec = await change(ctx, requests.createOptionSpec(value), "Save an OptionSpec", status);
      if (spec) {
        saved(ctx, source.element, spec, status);
      }
    },
    field("Start from", source.element),
    read,
    options.element,
  );
  return { element, fill };
}

export function render(root, ctx) {
  const room = roomForm(ctx);
  const preference = preferenceForm(ctx);
  const option = optionForm(ctx);
  append(
    root,
    h("h2", { tabindex: "-1" }, "Author"),
    h("p", {}, "Each save makes a new revision. An earlier revision never changes."),
    contextFailure(ctx),
    starterWorldSection(ctx, { room, preference, option }),
    room.element,
    preference.element,
    option.element,
  );
}
