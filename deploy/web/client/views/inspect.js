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

// The pages shown before any next one is asked for.
const FIRST = { reactions: null, knowledge: null };
const PROFILE_REASONS = { "not-installed": "not installed" };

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

function whereWords({ fork_ordinal, tick }) {
  if (fork_ordinal === null) {
    return "Factual Timeline";
  }
  return `Fork ${fork_ordinal}, ${tick === null ? "Tick not known" : `Tick ${tick}`}`;
}

function inputNodes({ inputs, inputs_total }) {
  if (inputs === null) {
    return h("p", {}, "What it read is not recorded.");
  }
  const unlisted = inputs_total - inputs.length;
  return [
    inputs.length === 0
      ? h("p", {}, "No input of it is listed.")
      : h("ul", {}, inputs.map((input) => h("li", {}, `Read ${inputWords(input)}`))),
    unlisted > 0 && h("p", {}, `${unlisted} more inputs are not listed.`),
  ];
}

function reactionItem(reaction) {
  const { seq, event_schema_id } = reaction;
  return h(
    "li",
    {},
    `${whereWords(reaction)}: ${event_schema_id}, Event ${seq} (simulated)`,
    inputNodes(reaction),
  );
}

function givenWords({ basis, from_seq, through_seq }) {
  if (basis !== "derived") {
    return "which Events it was given is not stated";
  }
  return from_seq === null ? "was given no Events" : `was given Events ${from_seq} to ${through_seq}`;
}

function knowledgeItem(entry) {
  return h(
    "li",
    {},
    `Fork ${entry.fork_ordinal}: writes ${list(entry.writes)}; reads ${list(entry.reads)}; ${givenWords(entry)} (simulated)`,
    entry.changes !== null && h("ul", {}, entry.changes.map((each) => h("li", {}, changeWords(each)))),
    entry.changes !== null &&
      entry.changes_total > entry.changes.length &&
      h("p", {}, `${entry.changes_total - entry.changes.length} earlier changes are not listed.`),
  );
}

function profileWords({ state, profile_id, reason }) {
  if (state === "installed") {
    return `${profile_id}, installed`;
  }
  return `not available: ${words(PROFILE_REASONS, reason ?? "no reason given")}.`;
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
  const notice = h("div", {});
  const shown = h("div", { class: "evidence" });
  const turn = turns(ctx);
  // The pages of the two lists that are shown. Each moves without the other.
  let pages = FIRST;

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
              if (await load({ ...pages, [name]: next })) {
                shown.querySelector(`[data-list="${name}"]`)?.focus();
              }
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
      h("p", {}, `Execution profile: ${profileWords(profile)}`),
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
          plugin.trust_state ?? "unknown",
          plugin.may_write === null ? "not known" : list(plugin.may_write),
        ]),
      ),
    ];
  }

  // Reads the pages `wanted`. Returns whether this is still the latest read.
  async function load(wanted) {
    const current = turn();
    const thing = chosenThing(ctx, "preview", preview);
    // What a next page replaces comes back if that page can be asked for again.
    const before = wanted === FIRST ? [] : [...shown.childNodes];
    replace(notice);
    replace(shown);
    if (!thing) {
      return true;
    }
    const forks = chosenThing(ctx, "ensemble", ensemble);
    const answer = await ctx.read(requests.evidence(thing.id, forks?.id, wanted.reactions, wanted.knowledge));
    if (!current()) {
      return false;
    }
    if (answer.ok && answer.data !== null) {
      pages = wanted;
      replace(shown, evidenceNodes(answer.data));
    } else {
      // A refusal may be about the Forks, so the preview is not marked by it.
      replace(notice, problemNode(answer));
      if (answer.status === 0 || answer.problem?.retryable) {
        append(shown, before);
      }
    }
    return true;
  }

  const restart = () => {
    pages = FIRST;
    return load(FIRST);
  };
  preview.addEventListener("change", restart);
  ensemble.addEventListener("change", restart);

  append(
    root,
    h("h2", { tabindex: "-1" }, "Inspect"),
    field("Decision Preview", preview),
    field("Forks of", ensemble),
    h("button", { type: "button", class: "quiet", onclick: restart }, "Read evidence"),
    notice,
    shown,
  );
}
