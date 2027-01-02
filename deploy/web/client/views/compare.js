// An ordinary Fork and an adversarial Fork of one Decision Preview, side by side.

import { append, field, form, h, replace } from "../dom.js";
import { requests } from "../gateway.js";
import {
  EXTERNAL_COPY_DISCLOSURE,
  buildRedactionPreview,
  collectAndExportShareableReport,
} from "../shareable-report.js";
import { AREAS, actionRows, forkTicks, worldFrame } from "../events.js";
import { mount } from "../viewport/world-viewport.js";
import { REPLAY_CLAIMS, badge, failureNode, problemNode, stateLine, withheldNode, words } from "../states.js";
import {
  allEvents,
  change,
  chosenThing,
  contextFailure,
  done,
  micro,
  readThing,
  thingKey,
  thingSelect,
  turns,
  whole,
  wholeTimeline,
} from "./shared.js";

const SIGNALS = [
  ["signal_a", "Area A"],
  ["signal_b", "Area B"],
  ["signal_c", "Area C"],
];
// Each condition, its name, and the value of area A it starts with.
const CONDITIONS = [
  ["ordinary", "Ordinary", "0.25"],
  ["adversarial", "Adversarial", "-0.75"],
];

// The most Ticks a Fork may be asked for.
const MOST_TICKS = 65535;
const NO_ACTION = "Submit a simulated action on Stage first. A Fork starts from its Timeline.";

const text = (value) => h("input", { type: "text", value });
const valueCell = (value) => h("td", {}, value === null || value === undefined ? "no value" : String(value));

function conditionInputs([condition, title, first]) {
  const name = text(title);
  const values = SIGNALS.map(([signal, area], position) => [signal, area, text(position === 0 ? first : "")]);
  const element = h(
    "fieldset",
    {},
    h("legend", {}, `${title} Fork (simulated)`),
    field(`${title}: name`, name),
    values.map(([, area, input]) => field(`${title}: ${area} value`, input)),
  );
  return { condition, title, name, values, element };
}

// The request's condition: each value given is set from the Fork's first Tick on.
function conditionOf({ condition, title, name, values }, tick, society) {
  const interventions = values
    .filter(([, , input]) => input.value.trim() !== "")
    .map(([signal, area, input], ordinal) => {
      const value = micro(input.value.trim(), `The ${area} value`);
      if (!Number.isSafeInteger(value)) {
        throw new Error(`The ${area} value of the ${title} Fork is too large.`);
      }
      return {
        ordinal,
        effective_tick: tick,
        target_entity_id: society,
        field: signal,
        operation: "set",
        value_micro: value,
      };
    });
  if (interventions.length === 0) {
    throw new Error(`Set at least one area value of the ${title} Fork.`);
  }
  const label = name.value.trim();
  if (label === "") {
    throw new Error(`Give the ${title} Fork a name.`);
  }
  return { label, condition, interventions };
}

function ensembleNode(ensemble) {
  return h(
    "div",
    {},
    stateLine(ensemble.state),
    h("p", {}, `Replay claim: ${words(REPLAY_CLAIMS, ensemble.replay_claim)}`),
    h(
      "ul",
      {},
      ensemble.forks.map((fork) =>
        h(
          "li",
          {},
          badge(fork.state),
          ` ${fork.label} (${fork.condition}, simulated)`,
          fork.recomputed_through_tick !== null && `, computed through Tick ${fork.recomputed_through_tick}`,
          fork.failure && failureNode(fork.failure),
        ),
      ),
    ),
    h("p", { class: "hint" }, "This Gateway produces no statistics over the Forks yet."),
    withheldNode(ensemble.availability),
  );
}

function valueTable(columns, firstTick, rows) {
  return h(
    "table",
    {},
    h("caption", {}, "Area values by Tick (simulated)"),
    h(
      "tr",
      {},
      h("th", { scope: "col" }, "Tick"),
      columns.flatMap(({ title }) => AREAS.map((area) => h("th", { scope: "col" }, `${title}: ${area.label}`))),
    ),
    Array.from({ length: rows }, (_, index) =>
      h(
        "tr",
        {},
        h("th", { scope: "row" }, firstTick + index),
        columns.flatMap(({ ticks }) => AREAS.map((area) => valueCell(ticks[index]?.[area.id]))),
      ),
    ),
  );
}

export function render(root, ctx) {
  const mode = ctx.session().mode_profile.mode;
  const preview = thingSelect(ctx, "preview", "Choose a Decision Preview");
  const chooser = thingSelect(ctx, "ensemble", "Choose a comparison");
  const horizon = text("3");
  // The comparison the slider stands in.
  let seen;
  const inputs = CONDITIONS.map(conditionInputs);

  const shown = h("div", { class: "compared" });
  const factual = h("div", {});
  const notes = h("div", {});
  const table = h("div", { class: "compared" });
  const slider = h("input", { type: "range", min: "1", max: "1", step: "1", value: "1" });
  const sliderText = h("output", {});
  const selected = h("p", { role: "status" });

  // What the stages draw: the Ticks before the Forks, their horizon and each Fork's values.
  let drawn = null;
  // One stage for each Fork whose values were read.
  let stages = [];
  const forks = h("div", { class: "forks" });
  const sides = h(
    "div",
    { hidden: true },
    field("Tick of the Forks", slider),
    h("p", {}, "Tick ", sliderText),
    forks,
    selected,
  );

  const draw = () => {
    const index = Number(slider.value);
    const tick = drawn.cut + index;
    replace(sliderText, String(tick));
    stages.forEach((stage, position) => {
      stage.show(worldFrame(tick, drawn.cut + drawn.horizon, drawn.columns[position].ticks[index - 1]));
    });
  };
  slider.addEventListener("input", draw);

  function mountStages(columns) {
    stages = columns.map(({ ordinal, title, ticks }) => {
      const world = h("div", { class: "world", "data-fork": ordinal });
      append(forks, h("section", {}, h("h4", {}, `${title}, simulated`), world));
      return mount(world, {
        onSelectEntity(area) {
          const { label } = AREAS.find((each) => each.id === area);
          const value = ticks[slider.value - 1]?.[area];
          replace(selected, `${title}, ${label}: ${value ?? "no value"} (simulated).`);
        },
      });
    });
  }

  function unmountStages() {
    stages.splice(0).forEach((stage) => stage.unmount());
    replace(forks);
  }

  const turn = turns(ctx);
  let left = false;
  ctx.onLeave(() => {
    left = true;
    unmountStages();
  });

  function clear() {
    drawn = null;
    sides.hidden = true;
    unmountStages();
    replace(factual);
    replace(notes);
    replace(table);
    replace(selected);
  }

  // The factual Timeline, and each Fork that has a Timeline, read side by side.
  async function showValues(ensemble, current) {
    const { timeline_id, seq } = ensemble.parent_cut;
    // A place of this read: what a late one says goes to a place that is gone.
    const place = h("div", {});
    append(factual, place);
    const events = await wholeTimeline(ctx, timeline_id, place);
    if (events === null || !current()) {
      return;
    }
    const actions = actionRows(events).filter((row) => row.seq <= seq);
    const columns = [];
    for (const fork of ensemble.forks) {
      const { ordinal } = fork;
      const title = `Fork ${ordinal}, ${fork.label} (${fork.condition})`;
      if (fork.timeline_id === null) {
        append(notes, h("p", {}, `${title} has no Timeline, so it has no values.`));
        continue;
      }
      const read = await allEvents(ctx, fork.timeline_id, seq + 1);
      if (!current()) {
        return;
      }
      if (read.answer) {
        append(notes, h("p", {}, `${title} could not be read.`), problemNode(read.answer));
        continue;
      }
      if (read.partial) {
        append(notes, h("p", { class: "problem" }, `Only the first Ticks of ${title} are shown.`));
      }
      columns.push({ ordinal, title, ticks: forkTicks(read.events, seq) });
    }
    drawn = { cut: actions.length, horizon: ensemble.horizon_ticks, columns };
    replace(
      factual,
      h("h4", {}, "Factual Timeline"),
      h(
        "p",
        {},
        "The factual Timeline has no area values. The Forks start after these simulated actions:",
      ),
      h(
        "ul",
        {},
        actions.map((row, index) => h("li", {}, `Tick ${index + 1}: simulated action, Event ${row.seq}`)),
      ),
    );
    const rows = Math.max(0, ...columns.map((each) => each.ticks.length));
    replace(table, rows > 0 && valueTable(columns, drawn.cut + 1, rows));
    if (columns.length > 0) {
      slider.max = String(ensemble.horizon_ticks);
      mountStages(columns);
      sides.hidden = false;
      draw();
    }
  }

  let activeEnsemble = null;
  let activeRoomRevision = null;
  const exportNotice = h("div", { role: "status" });
  const exportPreview = h("div", { class: "hint" });
  const ackBox = h("input", { type: "checkbox" });
  const optKeyBox = h("input", { type: "checkbox" });
  let exporting = false;

  const refreshExportPreview = () => {
    if (!activeEnsemble) {
      replace(exportPreview);
      return;
    }
    const summary = buildRedactionPreview(activeRoomRevision, optKeyBox.checked);
    const ulidLine =
      summary.persistent_ulids.length > 0
        ? `Persistent store ULIDs included (remain linkable across shared reports from the same store): ${summary.persistent_ulids.join(", ")}.`
        : "Persistent store ULIDs in Scenario Room participants and governance/privacy refs remain linkable across shared reports from the same store.";
    replace(
      exportPreview,
      h("p", {}, `Comparison ${activeEnsemble.id} ready. ${ulidLine}`),
      h("p", {}, `Omitted by default: ${summary.omitted_categories.join(", ")}.`),
    );
  };
  optKeyBox.addEventListener("change", refreshExportPreview);

  async function load() {
    const current = turn();
    const thing = chosenThing(ctx, "ensemble", chooser);
    clear();
    replace(shown);
    activeEnsemble = null;
    activeRoomRevision = null;
    refreshExportPreview();
    if (thing?.id !== seen) {
      seen = thing?.id;
      slider.value = "1";
    }
    if (!thing) {
      return;
    }
    const ensemble = await readThing(ctx, "ensemble", thing, requests.ensemble(thing.id), shown, current);
    if (!ensemble || !current()) {
      return;
    }
    activeEnsemble = ensemble;
    const prevAns = await ctx.read(requests.preview(ensemble.preview_id));
    if (!current()) {
      return;
    }
    if (prevAns.ok && prevAns.data?.inputs?.scenario_room) {
      const ref = prevAns.data.inputs.scenario_room;
      const roomAns = await ctx.read(requests.room(ref.id, ref.revision));
      if (!current()) {
        return;
      }
      if (roomAns.ok) {
        activeRoomRevision = roomAns.data;
      }
    }
    refreshExportPreview();
    replace(shown, ensembleNode(ensemble));
    await showValues(ensemble, current);
  }
  chooser.addEventListener("change", load);

  const create = form(
    "Compare two Forks",
    "Compare the Forks",
    async (status) => {
      const thing = chosenThing(ctx, "preview", preview);
      if (!thing) {
        throw new Error("Choose a Decision Preview first.");
      }
      const ticks = Number(whole(horizon.value.trim(), "Number of Ticks"));
      if (ticks < 1 || ticks > MOST_TICKS) {
        throw new Error(`Number of Ticks must be from 1 to ${MOST_TICKS}.`);
      }
      const read = await readThing(ctx, "preview", thing, requests.preview(thing.id), status);
      if (!read) {
        return;
      }
      const timeline = read.factual_timeline_id;
      if (timeline === null) {
        throw new Error(NO_ACTION);
      }
      const used = read.inputs.scenario_room;
      const room = await readThing(ctx, "room", used, requests.room(used.id, used.revision), status);
      if (!room) {
        return;
      }
      const societies = room.descriptor.participants.filter((each) => each.kind === "society");
      if (societies.length !== 1) {
        throw new Error("The Scenario Room needs exactly one society participant.");
      }
      const events = await wholeTimeline(ctx, timeline, status);
      if (events === null) {
        return;
      }
      // A refused first action leaves a Timeline that holds no Event.
      const actions = actionRows(events).length;
      if (actions === 0) {
        throw new Error(NO_ACTION);
      }
      const tick = actions + 1;
      const spec = requests.createEnsemble(thing.id, {
        parent_cut: { timeline_id: timeline, seq: events.at(-1).seq },
        horizon_ticks: ticks,
        profile_id: `deterministic-${mode}-v1`,
        conditions: inputs.map((each) => conditionOf(each, tick, societies[0].entity_id)),
        measures: [],
      });
      const receipt = await change(ctx, spec, "Compare two Forks", status);
      if (receipt && !left) {
        done(status, "admitted", `Comparison ${receipt.request_id} was accepted.`);
        chooser.value = thingKey({ id: receipt.request_id, revision: null });
        await load();
      }
    },
    h("p", { class: "simulated" }, "Simulated. A Fork changes nothing in the factual Timeline."),
    contextFailure(ctx),
    field("Decision Preview", preview),
    field("Number of Ticks", horizon),
    h("p", { class: "hint" }, "A value is set from the Fork's first Tick on. An empty one is left to the area."),
    inputs.map((each) => each.element),
  );

  const downloadZip = (blob, name) => {
    const url = URL.createObjectURL(blob);
    const link = h("a", { href: url, download: name });
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const runShareExport = async () => {
    if (exporting) {
      return;
    }
    if (!activeEnsemble) {
      replace(exportNotice, h("p", { class: "problem", role: "alert" }, "Load a comparison first."));
      return;
    }
    if (!ackBox.checked) {
      replace(
        exportNotice,
        h(
          "p",
          { class: "problem", role: "alert" },
          `Acknowledge the external-copy disclosure (${EXTERNAL_COPY_DISCLOSURE}) before exporting.`,
        ),
      );
      return;
    }
    exporting = true;
    replace(exportNotice, h("p", {}, "Building shareable Fork Comparison Report…"));
    try {
      const result = await collectAndExportShareableReport(
        ctx,
        activeEnsemble.preview_id,
        activeEnsemble.id,
        optKeyBox.checked,
        () => left,
      );
      if (!result || left) {
        return;
      }
      downloadZip(result.blob, result.fileName);
      replace(
        exportNotice,
        h("p", {}, `Saved ${result.fileName}. Share both digests out-of-band for offline verification:`),
        h("p", {}, `evidence_closure_digest: ${result.evidenceClosureDigest}`),
        h("p", {}, `viewer_digest: ${result.viewerDigest}`),
      );
    } catch (err) {
      replace(exportNotice, h("p", { class: "problem", role: "alert" }, String(err.message || err)));
    } finally {
      exporting = false;
    }
  };

  append(
    root,
    h("h2", { tabindex: "-1" }, "Compare"),
    create,
    h(
      "section",
      {},
      h("h3", {}, "Comparison (simulated)"),
      field("Show comparison", chooser),
      h("button", { type: "button", class: "quiet", onclick: load }, "Read comparison again"),
      shown,
      factual,
      notes,
      sides,
      table,
    ),
    h(
      "section",
      { class: "shareable-report" },
      h("h3", {}, "Shareable Fork Comparison Report (SRB1)"),
      h(
        "p",
        { class: "hint" },
        "Exports only this Decision Preview, Scenario Room revision, Factual Timeline, and Forks with private Preferences, unblinded digests, and default option keys omitted.",
      ),
      exportPreview,
      h(
        "label",
        { class: "disclosure" },
        ackBox,
        ` I understand exported copies leave PiglorOS erasure control (${EXTERNAL_COPY_DISCLOSURE}).`,
      ),
      h(
        "label",
        {},
        optKeyBox,
        " Include original option keys and labels (default replaces with option-0, option-1, …).",
      ),
      h("button", { type: "button", onclick: runShareExport }, "Export Shareable Report (.zip)"),
      exportNotice,
    ),
  );
}
