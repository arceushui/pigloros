// The Decision Preview, its factual Timeline, the world stage and the simulated action.

import { append, field, form, h, replace, select } from "../dom.js";
import { requests } from "../gateway.js";
import { AREAS, eventRow, worldFrame } from "../events.js";
import { mount } from "../viewport/world-viewport.js";
import {
  badge,
  calibrationWords,
  failureNode,
  problemNode,
  stateLine,
  uncertaintyWords,
  withheldNode,
} from "../states.js";
import {
  change,
  chosenThing,
  contextFailure,
  decimal,
  done,
  readThing,
  thingKey,
  thingSelect,
  turns,
  whole,
} from "./shared.js";

const MOST_PAGES = 20;
const score = (value) => (value / 1_000_000).toFixed(6);

// Every Event of `timeline`, or the answer that stopped the read.
async function allEvents(ctx, timeline) {
  const events = [];
  let from = 0;
  for (let page = 0; page < MOST_PAGES && from !== null; page += 1) {
    const answer = await ctx.read(requests.events(timeline, from));
    if (!answer.ok || answer.data === null) {
      return { answer };
    }
    events.push(...answer.data.events);
    from = answer.data.next_from_seq;
  }
  return { events, partial: from !== null };
}

function recommendation(value) {
  if (value.status === "computed") {
    return h(
      "div",
      {},
      h(
        "p",
        {},
        value.toss_up ? "Toss-up: no option is clearly ahead." : `Recommended option: ${value.option_key}`,
      ),
      h(
        "table",
        {},
        h("caption", {}, "Match Scores (simulated)"),
        h("tr", {}, h("th", { scope: "col" }, "Option"), h("th", { scope: "col" }, "Match Score")),
        value.scores.map((each) =>
          h("tr", {}, h("td", {}, each.option_key), h("td", {}, score(each.match_score_micro))),
        ),
      ),
    );
  }
  const words = {
    pending: "No result yet.",
    "insufficient-evidence": "Insufficient evidence: no option matches any dimension of the Preference.",
    withheld: "The Recommendation is withheld.",
  };
  return h("p", {}, words[value.status] ?? value.status);
}

function previewNode(preview) {
  return h(
    "div",
    {},
    stateLine(preview.state),
    h("p", { class: "simulated" }, "Simulated. Every proposal is inert and nothing acts on the real world."),
    preview.committed &&
      h("p", {}, badge("committed"), ` The result is Event ${preview.committed.seq} of its Timeline.`),
    preview.failure && failureNode(preview.failure),
    recommendation(preview.recommendation),
    h("p", {}, `Uncertainty: ${uncertaintyWords(preview.uncertainty)}`),
    h("p", {}, `Calibration Report: ${calibrationWords(preview.calibration)}`),
    preview.last_action &&
      h("p", {}, badge("committed"), ` Last simulated action: Event ${preview.last_action.seq}.`),
    withheldNode(preview.availability),
  );
}

export function render(root, ctx) {
  const context = ctx.context();
  const mode = ctx.session().mode_profile.mode;
  const room = thingSelect(ctx, "room", "Choose a Scenario Room");
  const preference = thingSelect(ctx, "preference", "Choose a Preference");
  const option = thingSelect(ctx, "option-spec", "Choose an OptionSpec");
  const profile = select([`deterministic-${mode}-v1`, `live-${mode}-v1`].map((id) => [id, id]));
  const preview = thingSelect(ctx, "preview", "Choose a Decision Preview");

  const shown = h("div", { class: "preview" });
  const timeline = h("div", { class: "timeline" });
  const world = h("div", { class: "world" });
  const selected = h("p", { role: "status" });
  const slider = h("input", { type: "range", min: "0", max: "0", step: "1", value: "0" });
  const sliderText = h("output", {}, "0");

  const body = select((context?.world_bodies ?? []).map((id) => [id, id]));
  const stage = mount(world, {
    onSelectEntity(area) {
      const { label } = AREAS.find((each) => each.id === area);
      replace(selected, `${label}: no value. Area values come with comparing Forks.`);
    },
    onProposeAction() {
      body.focus();
    },
  });
  const draw = () => {
    const tick = Number(slider.value);
    replace(sliderText, String(tick));
    stage.show(worldFrame(tick, Number(slider.max)));
  };
  slider.addEventListener("input", draw);
  ctx.onLeave(stage.unmount);

  const turn = turns(ctx);

  async function showTimeline(id, current) {
    if (id === null) {
      replace(timeline, h("p", {}, "No factual Timeline yet: the first simulated action makes it."));
      return;
    }
    ctx.things.add("timeline", id);
    const read = await allEvents(ctx, id);
    if (!current()) {
      return;
    }
    if (read.answer) {
      ctx.things.mark("timeline", id, undefined, read.answer.problem?.code);
      replace(timeline, problemNode(read.answer));
      return;
    }
    const { events } = read;
    const projected = await ctx.read(requests.projection(id));
    if (!current()) {
      return;
    }
    replace(
      timeline,
      h("p", {}, `Factual Timeline ${id}, ${events.length === 1 ? "1 Event" : `${events.length} Events`}.`),
      read.partial && h("p", { class: "problem" }, "Only the first Events are shown."),
      h(
        "ol",
        { class: "events" },
        events.map(eventRow).map((row) =>
          h("li", {}, badge("committed"), ` Event ${row.seq}: ${row.type}, by ${row.entity} (simulated)`),
        ),
      ),
      projected.ok && projected.data !== null
        ? h(
            "div",
            {},
            h(
              "p",
              {},
              badge("projected"),
              ` Projected up to Event ${projected.data.fold_cursor}. `,
              `${projected.data.entries.length} entries on the first page.`,
            ),
            withheldNode(projected.data.availability),
          )
        : problemNode(projected),
    );
  }

  async function load() {
    const current = turn();
    const thing = chosenThing(ctx, "preview", preview);
    replace(timeline);
    replace(shown);
    if (!thing) {
      draw();
      return;
    }
    const read = await readThing(ctx, "preview", thing, requests.preview(thing.id), shown, current);
    if (!current()) {
      return;
    }
    if (read) {
      replace(shown, previewNode(read));
      const used = read.inputs.scenario_room;
      const answer = await ctx.read(requests.room(used.id, used.revision));
      if (!current()) {
        return;
      }
      slider.max = String(answer.data?.descriptor.max_ticks ?? 0);
      if (!answer.ok) {
        append(
          shown,
          h("p", {}, "The Scenario Room of this preview could not be read, so the stage has no Ticks."),
          problemNode(answer),
        );
      }
      await showTimeline(read.factual_timeline_id, current);
      if (!current()) {
        return;
      }
    }
    draw();
  }
  preview.addEventListener("change", load);

  const ask = form(
    "Ask for a Decision Preview",
    "Ask for a preview",
    async (status) => {
      const bound = [
        ["room", room, requests.room, (read) => read.provenance.digest],
        ["preference", preference, requests.preference, (read) => read.digest],
        ["option-spec", option, requests.optionSpec, (read) => read.digest],
      ];
      const references = [];
      for (const [kind, chooser, request, digest] of bound) {
        const thing = chosenThing(ctx, kind, chooser);
        if (!thing) {
          throw new Error("Choose a Scenario Room, a Preference and an OptionSpec.");
        }
        const read = await readThing(ctx, kind, thing, request(thing.id, thing.revision), status);
        if (!read) {
          return;
        }
        references.push({ id: thing.id, revision: thing.revision, digest: digest(read) });
      }
      const [scenario_room, preferred, option_spec] = references;
      const spec = requests.createPreview({
        schema_version: 1,
        scenario_room,
        preference: preferred,
        option_spec,
        profile_id: profile.value,
      });
      const receipt = await change(ctx, spec, "Ask for a Decision Preview", status);
      if (receipt) {
        done(status, "admitted", `Decision Preview ${receipt.request_id} was accepted.`);
        preview.value = thingKey({ id: receipt.request_id, revision: null });
        await load();
      }
    },
    field("Scenario Room", room),
    field("Preference", preference),
    field("OptionSpec", option),
    field("Execution profile", profile),
  );

  const kind = select([
    ["impulse", "impulse: add to the velocity"],
    ["target_velocity", "target_velocity: set the velocity"],
  ]);
  const number = () => h("input", { type: "text", inputmode: "decimal" });
  const x = number();
  const z = number();
  const catalogue = h("input", { type: "text", inputmode: "numeric" });
  const tick = h("input", { type: "text", inputmode: "numeric" });
  const act = form(
    "Propose a simulated action",
    "Submit simulated action",
    async (status) => {
      const thing = chosenThing(ctx, "preview", preview);
      if (!thing) {
        throw new Error("Choose a Decision Preview first.");
      }
      const action = {
        actor: ctx.actor,
        body: body.value,
        kind: kind.value,
        x: decimal(x.value.trim(), "X"),
        z: decimal(z.value.trim(), "Z"),
        catalogueVersion: whole(catalogue.value.trim(), "Catalogue version"),
        tick: whole(tick.value.trim(), "World Tick"),
      };
      // The head is read again, so that the action names what the Timeline holds now.
      const current = await readThing(ctx, "preview", thing, requests.preview(thing.id), status);
      if (!current) {
        return;
      }
      let head = 0;
      if (current.factual_timeline_id !== null) {
        const read = await allEvents(ctx, current.factual_timeline_id);
        if (read.answer || read.partial) {
          replace(
            status,
            read.answer
              ? problemNode(read.answer)
              : h("p", { class: "problem", role: "alert" }, "The Timeline is too long to read."),
          );
          return;
        }
        head = read.events.at(-1)?.seq ?? 0;
      }
      const spec = requests.submitAction(thing.id, { ...action, observedSeq: head });
      const receipt = await change(ctx, spec, "Submit a simulated action", status);
      if (receipt) {
        done(status, "committed", `Simulated action is Event ${receipt.seq} of Timeline ${receipt.timeline_id}.`);
        await load();
      }
    },
    h("p", { class: "simulated" }, "Simulated. It changes the simulation only."),
    contextFailure(ctx),
    context?.world_bodies.length === 0 &&
      h("p", { class: "hint" }, "This host names no world body, so it will refuse an action."),
    field("World body", body),
    field("Kind", kind),
    field("X, in metres per second", x),
    field("Z, in metres per second", z),
    field("Catalogue version", catalogue, "Ask whoever runs this host for this number."),
    field("World Tick", tick, "Ask whoever runs this host for this number."),
  );

  append(
    root,
    h("h2", { tabindex: "-1" }, "Stage"),
    ask,
    h("section", {}, h("h3", {}, "Decision Preview"), field("Show", preview),
      h("button", { type: "button", class: "quiet", onclick: load }, "Read again"), shown),
    h("section", {}, h("h3", {}, "Factual Timeline"), timeline),
    h(
      "section",
      {},
      h("h3", {}, "World stage (simulated)"),
      h(
        "p",
        { class: "hint" },
        "No area shows a number yet. Area values come with comparing Forks, ",
        "which this client cannot do yet.",
      ),
      field("Tick", slider),
      h("p", {}, "Tick ", sliderText),
      world,
      selected,
    ),
    act,
  );
  draw();
}
