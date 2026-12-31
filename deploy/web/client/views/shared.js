// What more than one view needs.

import { h, replace } from "../dom.js";
import { requests } from "../gateway.js";
import { badge, problemNode, stateLine } from "../states.js";
import { verdict } from "../requests.js";
import { MARKS } from "../things.js";

export const ID_FORM = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/;

export const thingKey = (thing) => `${thing.id}:${thing.revision ?? ""}`;

export function thingText({ id, revision, mark }) {
  const version = revision === null ? "" : ` revision ${revision}`;
  return `${id}${version}${mark ? ` (${MARKS[mark]})` : ""}`;
}

// A choice among the things of one kind, kept current as the list changes.
export function thingSelect(ctx, kind, empty, props = {}) {
  const element = h("select", props);
  const fill = () => {
    const chosen = element.value;
    replace(
      element,
      h("option", { value: "" }, empty),
      ctx.things.of(kind).map((thing) => h("option", { value: thingKey(thing) }, thingText(thing))),
    );
    element.value = chosen;
    if (element.value !== chosen) {
      element.value = "";
    }
  };
  fill();
  ctx.onChange(fill);
  return element;
}

export function chosenThing(ctx, kind, element) {
  return ctx.things.of(kind).find((thing) => thingKey(thing) === element.value);
}

// What a view shows when the host's settings could not be read: the failure and a way to read
// them again. Nothing is said about the host then.
export function contextFailure(ctx) {
  const failure = ctx.contextFailure();
  return (
    failure !== null &&
    h(
      "div",
      { class: "context-failure" },
      h("p", {}, "The settings of this host could not be read, so parts of this view are empty."),
      problemNode(failure),
      h("button", { type: "button", onclick: ctx.reloadContext }, "Read the host's settings again"),
    )
  );
}

const MOST_PAGES = 20;

// Every Event of `timeline` from `start` on, or the answer that stopped the read.
export async function allEvents(ctx, timeline, start = 0) {
  const events = [];
  let from = start;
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

// Every Event of `timeline`, or null when `place` says why not all of them could be read.
export async function wholeTimeline(ctx, timeline, place) {
  const read = await allEvents(ctx, timeline);
  if (read.answer) {
    replace(place, problemNode(read.answer));
    return null;
  }
  if (read.partial) {
    replace(place, h("p", { class: "problem", role: "alert" }, "The Timeline is too long to read."));
    return null;
  }
  return read.events;
}

// Tells a late answer from the latest one. Each call starts a turn and returns whether it is
// still the latest; leaving the view ends every turn.
export function turns(ctx) {
  let latest = 0;
  ctx.onLeave(() => {
    latest += 1;
  });
  return () => {
    latest += 1;
    const mine = latest;
    return () => mine === latest;
  };
}

// Reads one thing, marking it by the problem's code when the read is refused. A refusal of a
// read that is no longer `current` changes nothing.
export async function readThing(ctx, kind, thing, spec, place, current = () => true) {
  const answer = await ctx.read(spec);
  if (answer.ok && answer.data !== null) {
    return answer.data;
  }
  if (current()) {
    ctx.things.mark(kind, thing.id, thing.revision, answer.problem?.code);
    replace(place, problemNode(answer));
  }
  return null;
}

const REJECTED = ["admission-rejected", "approval-rejected"];

export const RETRY_PROVES_NOTHING = "That answer is about the retry. It says nothing about the first try.";

// Sends a change and shows in `status` how far it got. Returns the answer's data on success.
export async function change(ctx, spec, label, status) {
  replace(status, stateLine("submitted"));
  const { state, answer } = await ctx.requests.submit(spec, label);
  if (state === "success") {
    replace(status);
    return answer.data;
  }
  const kept = ctx.requests.all().some((record) => record.op === spec.op && record.path === spec.path);
  const rejected = state === "refused" && REJECTED.includes(answer.problem.code);
  replace(
    status,
    stateLine(rejected ? "rejected" : state),
    answer && problemNode(answer),
    // Said when a retry was refused after a lost answer, so that the two lines do not clash.
    state === "unknown" && verdict(answer) !== "unknown" && h("p", {}, RETRY_PROVES_NOTHING),
    // A change that was not sent, or is still on its way, has nothing kept to point at.
    kept && state !== "submitted" && state !== "blocked" && h("p", {}, "It is kept under Unsettled requests."),
  );
  return null;
}

export function done(status, state, text) {
  replace(status, h("p", { class: "state-line" }, badge(state), " ", text));
}

export function decimal(text, name) {
  const value = Number(text);
  if (text === "" || !Number.isFinite(value)) {
    throw new Error(`${name} must be a number.`);
  }
  return value;
}

export const micro = (text, name) => Math.round(decimal(text, name) * 1_000_000);

export function whole(text, name) {
  if (!/^(0|[1-9][0-9]*)$/.test(text)) {
    throw new Error(`${name} must be a whole number.`);
  }
  return text;
}

export const fromMicro = (value) => String(value / 1_000_000);
