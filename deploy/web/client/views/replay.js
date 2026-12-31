// Replaying one Timeline of an export, and reading what the Replay found.

import { field, form, h, replace, select } from "../dom.js";
import { requests } from "../gateway.js";
import { REPLAY_CLAIMS, VERIFICATION, failureNode, stateLine, withheldNode, words } from "../states.js";
import { ID_FORM, change, chosenThing, done, readThing, thingKey, thingSelect, turns } from "./shared.js";

const claim = (value) => words(REPLAY_CLAIMS, value);

// A request cannot ask for an incompatible profile as the weakest claim it accepts.
const MINIMUM_CLAIMS = Object.entries(REPLAY_CLAIMS).filter(([value]) => value !== "incompatible-profile");

// An id typed by hand, or picked from the things of one kind. The Gateway cannot list what a
// person made, and an export may have been made elsewhere.
function idInput(ctx, kind) {
  const list = h("datalist", { id: `replay-${kind}-ids` });
  const fill = () => replace(list, ctx.things.of(kind).map(({ id }) => h("option", { value: id })));
  fill();
  ctx.onChange(fill);
  const input = h("input", { type: "text", autocomplete: "off", spellcheck: "false", size: "30", list: list.id });
  const read = (name) => {
    const id = input.value.trim().toUpperCase();
    if (!ID_FORM.test(id)) {
      throw new Error(`${name} must be a full id.`);
    }
    return id;
  };
  return { input, list, read };
}

function replayNodes(read) {
  return [
    stateLine(read.state),
    read.verification_outcome !== null &&
      h("p", {}, `Verification: ${words(VERIFICATION, read.verification_outcome)}`),
    h("p", {}, `Replay claim: ${claim(read.replay_claim)}`),
    read.failure !== null && failureNode(read.failure),
    h("p", {}, `Timeline ${read.timeline_id} of export ${read.export_id}.`),
    read.result_digest !== null && h("p", { class: "hint digest" }, `Result digest: ${read.result_digest}`),
    read.divergence_report_digest !== null &&
      h("p", { class: "hint digest" }, `Divergence report digest: ${read.divergence_report_digest}`),
    withheldNode(read.availability),
  ];
}

export function replays(ctx) {
  const chooser = thingSelect(ctx, "replay", "Choose a Replay");
  const shown = h("div", { class: "replay" });
  const turn = turns(ctx);
  let left = false;
  ctx.onLeave(() => {
    left = true;
  });

  async function show() {
    const current = turn();
    const thing = chosenThing(ctx, "replay", chooser);
    replace(shown);
    if (!thing) {
      return;
    }
    const read = await readThing(ctx, "replay", thing, requests.replay(thing.id), shown, current);
    if (read && current()) {
      replace(shown, replayNodes(read));
    }
  }
  chooser.addEventListener("change", show);

  const exported = idInput(ctx, "export");
  const timeline = idInput(ctx, "timeline");
  const minimum = select(MINIMUM_CLAIMS);

  // The request names the manifest the export has now, so the export is read first.
  async function start(status) {
    const id = exported.read("Export");
    const timelineId = timeline.read("Timeline");
    replace(status);
    const spec = requests.export(id);
    const read = await readThing(ctx, "export", { id, revision: null }, spec, status, () => !left);
    // A view that was left, or drawn again after an erasure, asks for nothing.
    if (!read || left) {
      return;
    }
    if (!read.repro_manifest) {
      throw new Error("This export has no list of contents any more, so it cannot be replayed.");
    }
    const asked = requests.createReplay(id, read.repro_manifest.digest, timelineId, minimum.value);
    const receipt = await change(ctx, asked, "Start a Replay", status);
    if (receipt && !left) {
      const replay = requests.replayId(receipt);
      done(status, "admitted", `Replay ${replay} was accepted.`);
      chooser.value = thingKey({ id: replay, revision: null });
      await show();
    }
  }

  return h(
    "section",
    {},
    form(
      "Replay a Timeline",
      "Start the Replay",
      start,
      h("p", { class: "hint" }, "A Replay runs the recorded Events of one Timeline of an export again and checks the result."),
      field("Export", exported.input, "Choose one of your exports, or type its id."),
      exported.list,
      field("Timeline", timeline.input, "A Timeline that is in that export."),
      timeline.list,
      field("Weakest claim to accept", minimum),
    ),
    field("Show Replay", chooser),
    h("button", { type: "button", class: "quiet", onclick: show }, "Check Replay status"),
    shown,
  );
}
