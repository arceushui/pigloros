// Changes that have no settled answer: their keys, their bodies and when they may be sent again.
// A request is sent again only with the same key and body.

import { createStore, storedKeys } from "./things.js";

export const MAX_AGE_MS = 24 * 60 * 60 * 1000;

// What an answer says about the change.
export function verdict(answer) {
  if (answer.ok) {
    return answer.data === null ? "unknown" : "success";
  }
  if (answer.status === 502 && answer.problem?.code === "gateway-not-reached") {
    return "not-sent";
  }
  if (answer.status === 0 || answer.status >= 500 || answer.problem === null) {
    return "unknown";
  }
  return answer.problem.retryable ? "later" : "refused";
}

// Removes every stored body that is 24 hours old, whoever signed in to store it. Returns whether
// there was one.
export function sweepStores(storage = localStorage, now = Date.now) {
  const limit = now() - MAX_AGE_MS;
  let dropped = false;
  for (const key of storedKeys(storage)) {
    const store = createStore(key, storage);
    const value = store.read();
    const unsettled = value.unsettled.filter((record) => record.madeAt > limit);
    if (unsettled.length < value.unsettled.length) {
      store.write({ ...value, unsettled });
      dropped = true;
    }
  }
  return dropped;
}

// One change of a kind may be open at a time, so that a lost answer is never asked for twice.
function same(record, spec) {
  return record.op === spec.op && record.path === spec.path;
}

export function createRequests({ store, send, settled, changed, now = Date.now }) {
  const inFlight = new Set();

  const all = () => store.read().unsettled;

  function save(update) {
    const value = store.read();
    value.unsettled = update(value.unsettled);
    store.write(value);
    changed();
  }

  const remove = (key) => save((records) => records.filter((record) => record.key !== key));

  // Keeps `record` only if nothing removed it while it was being sent.
  const keep = (record) =>
    save((records) => records.map((each) => (each.key === record.key ? record : each)));

  async function attempt(record) {
    if (inFlight.has(record.key)) {
      return { state: "submitted", record };
    }
    inFlight.add(record.key);
    let answer;
    try {
      // Before an erasure is asked for, now or again, every other stored body goes.
      if (record.op === "requestErasure") {
        save((records) => records.filter((each) => each.op === record.op));
      }
      record.tries += 1;
      // A record without a status is on its way, also as another tab sees it.
      delete record.status;
      delete record.code;
      keep(record);
      answer = await send(record);
    } finally {
      inFlight.delete(record.key);
    }
    const found = verdict(answer);
    if (found === "success") {
      remove(record.key);
      await settled(record, answer.data);
    } else if (found === "refused" && record.tries === 1 && !record.unanswered) {
      remove(record.key);
    } else {
      record.unanswered ||= found === "unknown";
      // A try that did not reach the Gateway leaves an earlier refusal for now as it was.
      record.refusedForNow = found === "later" || (found === "not-sent" && record.refusedForNow === true);
      record.code = answer.problem?.code ?? null;
      record.status = answer.status;
      record.retryable = answer.problem?.retryable ?? true;
      keep(record);
    }
    // After a lost answer, a refusal of the retry says nothing about the first try.
    const state = record.unanswered && found !== "success" ? "unknown" : found;
    return { state, answer, record };
  }

  return {
    all,
    remove,
    // Sends a new change. The same change asked for again is the same request.
    async submit(spec, label) {
      const open = all().find((record) => same(record, spec) && record.body === spec.body);
      if (open) {
        return attempt(open);
      }
      // Only a settled request, or one that never reached the Gateway, may be replaced. One that
      // is on its way, from this tab or another, whose answer was lost or that was refused for
      // now keeps its key.
      const other = all().find((record) => same(record, spec));
      if (other && (other.unanswered || other.refusedForNow || other.status === undefined)) {
        changed();
        return { state: "blocked", record: other };
      }
      const record = {
        key: crypto.randomUUID(),
        op: spec.op,
        method: spec.method,
        path: spec.path,
        body: spec.body,
        label,
        madeAt: now(),
        tries: 0,
        unanswered: false,
      };
      // Nothing is sent unless its key is kept first.
      save((records) => [...records.filter((each) => !same(each, spec)), record]);
      return attempt(record);
    },
    retry(key) {
      const record = all().find((each) => each.key === key);
      return record ? attempt(record) : Promise.resolve(null);
    },
    // A request found when the client starts got no answer that the client saw.
    startup() {
      save((records) => records.map((record) => ({ ...record, unanswered: true })));
    },
    // Drops every stored body but those of `op`.
    dropAllBut(op) {
      save((records) => records.filter((record) => record.op === op));
    },
  };
}
