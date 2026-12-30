// The evidence of a Decision Preview: what the simulation rules read and wrote in its Forks.
// It is built on every read and kept nowhere.

import { append, field, h, replace } from "../dom.js";
import { requests } from "../gateway.js";
import {
  REPLAY_CLAIMS,
  badge,
  calibrationWords,
  problemNode,
  uncertaintyWords,
  withheldNode,
  words,
} from "../states.js";
import { chosenThing, thingSelect, turns } from "./shared.js";

const claim = (value) => words(REPLAY_CLAIMS, value);
const list = (names) => names.join(", ") || "nothing";

function changeWords({ field: signal, value_micro, effective_tick }) {
  return `${signal} set to ${value_micro / 1_000_000} from Tick ${effective_tick}`;
}

function inputWords(input) {
  if (input.kind === "event") {
    return `Event ${input.seq}`;
  }
  if (input.kind === "intervention") {
    return `a change you made: ${changeWords(input)} (reason: ${input.rationale})`;
  }
  return `another input (${input.class ?? input.kind})`;
}

function reactionItem(reaction) {
  const { fork_ordinal, tick, seq, event_schema_id, inputs, inputs_total } = reaction;
  const where = fork_ordinal === null ? "Factual Timeline" : `Fork ${fork_ordinal}, Tick ${tick}`;
  return h(
    "li",
    {},
    `${where}: ${event_schema_id}, Event ${seq} (simulated)`,
    inputs === null
      ? h("p", {}, "What it read is not recorded.")
      : h("ul", {}, inputs.map((input) => h("li", {}, `Read ${inputWords(input)}`))),
    inputs !== null && inputs_total > inputs.length && h("p", {}, `${inputs_total - inputs.length} more inputs are not listed.`),
  );
}

function knowledgeItem(entry) {
  const given = entry.from_seq === null ? "no Events" : `Events ${entry.from_seq} to ${entry.through_seq}`;
  return h(
    "li",
    {},
    `Fork ${entry.fork_ordinal}: writes ${list(entry.writes)}; reads ${list(entry.reads)}; was given ${given} (simulated)`,
    entry.changes !== null && h("ul", {}, entry.changes.map((each) => h("li", {}, changeWords(each)))),
    entry.changes !== null &&
      entry.changes_total > entry.changes.length &&
      h("p", {}, `${entry.changes_total - entry.changes.length} earlier changes are not listed.`),
  );
}

function table(caption, columns, rows) {
  return h(
    "table",
    {},
    h("caption", {}, caption),
    h("tr", {}, columns.map((name) => h("th", { scope: "col" }, name))),
    rows.map((cells) => h("tr", {}, cells.map((cell) => h("td", {}, cell)))),
  );
}

export function render(root, ctx) {
  const preview = thingSelect(ctx, "preview", "Choose a Decision Preview");
  const ensemble = thingSelect(ctx, "ensemble", "No Forks: the preview part only");
  const shown = h("div", { class: "evidence" });
  const turn = turns(ctx);
  // The pages of the two lists that are shown. Each moves without the other.
  let pages = { reactions: null, knowledge: null };

  // A list with a heading of its own, and the way to its next page.
  function paged(name, title, items, next, note) {
    return h(
      "section",
      {},
      h("h3", { tabindex: "-1", "data-list": name }, title),
      note && h("p", { class: "hint" }, note),
      items.length === 0 ? h("p", {}, "None.") : h("ul", {}, items),
      next &&
        h(
          "button",
          {
            type: "button",
            class: "quiet",
            onclick: async () => {
              pages[name] = next;
              await load();
              shown.querySelector(`[data-list="${name}"]`)?.focus();
            },
          },
          `Next ${name}`,
        ),
    );
  }

  function evidenceNodes(evidence) {
    const { execution_profile: profile, claims } = evidence;
    return [
      h("p", { class: "simulated" }, "Simulated. This is what the simulation recorded, not what caused what."),
      h("p", {}, `Replay claim: ${claim(claims.replay_claim)}`),
      h("p", {}, `Counterfactual claim: ${claims.counterfactual_claim ?? "none"}`),
      h("p", {}, `Execution profile: ${profile.profile_id ?? "unknown"}, ${profile.state}`),
      h("p", {}, `Uncertainty: ${uncertaintyWords(evidence.uncertainty)}`),
      h("p", {}, `Calibration Report: ${calibrationWords(evidence.calibration)}`),
      h(
        "ul",
        {},
        evidence.authorization.map(({ subject, consent_refs }) =>
          h("li", {}, `Read under consent ${consent_refs.join(" and ")} (${subject})`),
        ),
      ),
      withheldNode(evidence.availability),
      evidence.forks.length > 0 &&
        table(
          "Forks (simulated)",
          ["Fork", "State", "In this evidence", "Replay claim"],
          evidence.forks.map((fork) => [
            fork.fork_ordinal,
            badge(fork.state),
            fork.included ? "yes" : "no",
            claim(fork.replay_claim),
          ]),
        ),
      paged(
        "reactions",
        "Reactions",
        evidence.reactions.map(reactionItem),
        evidence.next_cursor,
        "What a rule read is not a claim that one thing caused another.",
      ),
      paged("knowledge", "What each area knew", evidence.knowledge.map(knowledgeItem), evidence.knowledge_next_cursor),
      table(
        "Plugins",
        ["Plugin", "Version", "Trust today", "May write"],
        evidence.plugins.map((plugin) => [
          plugin.plugin_id,
          plugin.version,
          plugin.trust_state,
          plugin.may_write === null ? "not known" : list(plugin.may_write),
        ]),
      ),
    ];
  }

  async function load() {
    const current = turn();
    const thing = chosenThing(ctx, "preview", preview);
    replace(shown);
    if (!thing) {
      return;
    }
    const forks = chosenThing(ctx, "ensemble", ensemble);
    const answer = await ctx.read(requests.evidence(thing.id, forks?.id, pages.reactions, pages.knowledge));
    if (!current()) {
      return;
    }
    // A refusal may be about the Forks, so the preview is not marked by it.
    replace(shown, answer.ok && answer.data !== null ? evidenceNodes(answer.data) : problemNode(answer));
  }

  const restart = () => {
    pages = { reactions: null, knowledge: null };
    return load();
  };
  preview.addEventListener("change", restart);
  ensemble.addEventListener("change", restart);

  append(
    root,
    h("h2", { tabindex: "-1" }, "Inspect"),
    field("Decision Preview", preview),
    field("Forks of", ensemble),
    h("button", { type: "button", class: "quiet", onclick: restart }, "Read evidence"),
    shown,
  );
}
