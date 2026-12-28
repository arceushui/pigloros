// Starts the client: sign-in, navigation, the list of things and the unsettled requests.

import { append, check, field, form, h, replace } from "./dom.js";
import { call, requests as api } from "./gateway.js";
import { createRequests } from "./requests.js";
import { FEATURES, badge, problemNode, problemWords, stateLine } from "./states.js";
import { createStore, createThings, storageKey } from "./things.js";
import { thingKey, thingText } from "./views/shared.js";
import * as author from "./views/author.js";
import * as compare from "./views/compare.js";
import * as finish from "./views/finish.js";
import * as inspect from "./views/inspect.js";
import * as stage from "./views/stage.js";

const VIEWS = { author, stage, compare, inspect, finish };
const TITLES = { author: "Author", stage: "Stage", compare: "Compare", inspect: "Inspect", finish: "Finish" };
const ID_KEY = "piglor.id";
const REMEMBERED_KEY = "piglor.remembered";
const ID_FORM = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/;
const CONTRACTS = ["1.0.0-draft", "1.0.0"];
const SWEEP_MS = 60000;
const NETWORK = {
  absent: "no network",
  denied: "no network permission",
  "capability-granted": "network permission granted",
};
const KINDS = {
  room: "Scenario Rooms",
  preference: "Preferences",
  "option-spec": "OptionSpecs",
  preview: "Decision Previews",
  timeline: "Timelines",
  export: "Exports",
  erasure: "Erasures",
};

const at = (id) => document.getElementById(id);

// The signed-in person's state. Nothing here but the list and the unsettled requests is stored.
let signed = null;

function announce(...content) {
  replace(at("announce"), ...content);
}

function changed() {
  if (signed) {
    signed.listeners.forEach((listener) => listener());
    drawAside();
  }
}

async function readSession() {
  const answer = await call(signed.person, api.session());
  if (answer.ok && answer.data !== null) {
    signed.session = answer.data;
    drawHeader();
  }
  return answer;
}

async function readContext() {
  const answer = await call(signed.person, api.authoringContext());
  signed.context = answer.ok ? answer.data : null;
  noteRedaction(signed.context?.redaction_generation);
}

// What the client does when the Gateway reports that data was erased: every copy it shows is
// dropped and read again, and every stored request body but the erasure's goes.
async function dropCopies(params = {}) {
  signed.requests.dropAllBut("requestErasure");
  signed.checked.clear();
  Object.assign(signed.pending, params);
  // One erasure can show itself twice; the second sign only adds to what is shown again.
  if (signed.dropping) {
    return;
  }
  signed.dropping = true;
  await readSession();
  await readContext();
  signed.dropping = false;
  show(signed.view, signed.pending);
  signed.pending = {};
  announce("Data was erased. The copies shown here were dropped and read again.");
}

function noteRedaction(generation) {
  if (generation === undefined) {
    return;
  }
  const rose = signed.redaction !== undefined && generation > signed.redaction;
  signed.redaction = Math.max(generation, signed.redaction ?? 0);
  if (rose) {
    dropCopies();
  }
}

function erasureSeen(erasure) {
  if (!signed.erasures.has(erasure)) {
    signed.erasures.add(erasure);
    dropCopies({ erasure });
  }
}

// Records what a settled request made. Only ids are kept, never the answer.
async function settled(record, data) {
  const { things } = signed;
  const made = {
    createScenarioRoom: () => things.add("room", data.id, data.revision),
    deriveScenarioRoomRevision: () => things.add("room", data.id, data.revision),
    createPreference: () => things.add("preference", data.id, data.revision),
    createOptionSpec: () => things.add("option-spec", data.id, data.revision),
    createDecisionPreview: () => things.add("preview", data.request_id),
    submitSimulatedAction: () => things.add("timeline", data.timeline_id),
    createExport: () => things.add("export", data.request_id),
    requestErasure: () => things.add("erasure", data.request_id),
    // The receipt says the consent is gone, whether or not the Session can be read again.
    revokeConsent: async () => {
      const revoked = signed.session.consents.find((each) => each.consent_ref === data.consent_ref);
      if (revoked) {
        revoked.state = data.state;
        changed();
      }
      await readSession();
      changed();
    },
  };
  await made[record.op]?.();
}

function context() {
  return {
    get actor() {
      return signed.person;
    },
    session: () => signed.session,
    context: () => signed.context,
    things: signed.things,
    requests: signed.requests,
    read: (spec) => call(signed.person, spec),
    onChange: (listener) => signed.listeners.push(listener),
    noteRedaction,
    erasureSeen,
  };
}

function show(view, params) {
  signed.view = view;
  signed.listeners = [];
  for (const button of at("views").children) {
    if (button.dataset.view === view) {
      button.setAttribute("aria-current", "page");
    } else {
      button.removeAttribute("aria-current");
    }
  }
  const main = at("main");
  replace(main);
  VIEWS[view].render(main, context(), params);
}

function drawHeader() {
  const { mode_profile: profile } = signed.session;
  const mode = profile.mode === "air-gapped" ? "Air-Gapped mode" : profile.mode === "local" ? "Local mode" : `Mode ${profile.mode}`;
  const grants = profile.network_grants.length > 0 ? `, operator grants: ${profile.network_grants.join(", ")}` : "";
  replace(at("mode"), `${mode} · ${NETWORK[profile.network] ?? profile.network}${grants}`);
  const missing = FEATURES.flatMap(([feature, needed]) => {
    const lacking = needed.filter((operation) => !signed.session.grants.includes(operation));
    return lacking.length > 0 ? [`${feature}: this sign-in lacks ${lacking.join(", ")}`] : [];
  });
  replace(
    at("missing"),
    missing.length > 0 && [
      h("p", {}, badge("degraded"), " Some features won't work:"),
      h("ul", {}, missing.map((line) => h("li", {}, line))),
    ],
  );
  replace(
    at("account"),
    h("p", {}, `Signed in, acting as the id ending in ${signed.person.slice(-6)}.`),
    h("button", { type: "button", class: "quiet", onclick: () => leave(false) }, "Sign out"),
    h("button", { type: "button", class: "quiet", onclick: askForget }, "Forget me"),
    h("div", { id: "forget" }),
  );
}

function leave(forget) {
  if (forget) {
    signed.store.forget();
  }
  sessionStorage.removeItem(ID_KEY);
  localStorage.removeItem(REMEMBERED_KEY);
  location.reload();
}

function askForget() {
  replace(
    at("forget"),
    h(
      "p",
      { role: "alert" },
      "This removes your list of things and your unsettled requests from this browser. ",
      "The list cannot be rebuilt: the Gateway cannot list what you made.",
    ),
    h("button", { type: "button", onclick: () => leave(true) }, "Yes, forget me"),
    h("button", { type: "button", class: "quiet", onclick: () => replace(at("forget")) }, "Keep my list"),
  );
  at("forget").querySelector("button").focus();
}

function summary(kind, data) {
  switch (kind) {
    case "room":
      return `${data.descriptor.participants.length} participants, ${data.descriptor.max_ticks} Ticks`;
    case "preference":
      return data.weights.map((each) => `${each.dimension} ${each.weight_micro / 1_000_000}`).join(", ");
    case "option-spec":
      return data.options.map((each) => each.label).join(", ");
    case "timeline":
      return `${data.events.length} Events on the first page`;
    default:
      return data.state;
  }
}

const READS = {
  room: ({ id, revision }) => api.room(id, revision),
  preference: ({ id, revision }) => api.preference(id, revision),
  "option-spec": ({ id, revision }) => api.optionSpec(id, revision),
  preview: ({ id }) => api.preview(id),
  timeline: ({ id }) => api.events(id, 0),
  export: ({ id }) => api.export(id),
  erasure: ({ id }) => api.erasure(id),
};

async function checkThing(thing, place) {
  const { things, checked } = signed;
  const answer = await call(signed.person, READS[thing.kind](thing));
  const found =
    answer.ok && answer.data !== null
      ? h("p", {}, summary(thing.kind, answer.data))
      : problemNode(answer);
  checked.set(`${thing.kind}:${thingKey(thing)}`, found);
  replace(place, found);
  things.mark(thing.kind, thing.id, thing.revision, answer.problem?.code);
}

function thingItem(thing) {
  const place = h("div", { role: "status" }, signed.checked.get(`${thing.kind}:${thingKey(thing)}`));
  return h(
    "li",
    { "data-kind": thing.kind },
    h("span", { class: "id" }, thingText(thing)),
    h("span", { class: "hint" }, ` made ${new Date(thing.madeAt).toLocaleString()}`),
    h(
      "button",
      { type: "button", class: "quiet", "aria-label": `Check ${thing.kind} ${thingText(thing)}`, onclick: () => checkThing(thing, place) },
      "Check",
    ),
    place,
  );
}

async function retry(key) {
  const { requests } = signed;
  announce(stateLine("submitted"));
  const result = await requests.retry(key);
  if (result === null) {
    announce("That request is no longer kept.");
    return;
  }
  if (result.state === "success") {
    const { seq, commit, state } = result.answer.data;
    const reached = state === "admitted" ? "admitted" : "complete";
    announce(
      stateLine((seq ?? commit?.seq) === undefined ? reached : "committed"),
      `${result.record.label}: the Gateway answered.`,
    );
  } else {
    announce(stateLine(result.state), result.answer && problemNode(result.answer));
  }
}

function requestItem(record) {
  const answered = record.retryable === false ? "refused" : "later";
  const state = record.unanswered
    ? "unknown"
    : record.status === undefined
      ? "submitted"
      : record.status === 502
        ? "not-sent"
        : answered;
  const answer = { status: record.status, problem: { code: record.code, retryable: record.retryable } };
  return h(
    "li",
    {},
    h("strong", {}, record.label),
    h("span", { class: "hint" }, ` first sent ${new Date(record.madeAt).toLocaleString()}`),
    stateLine(state),
    record.code && h("p", {}, `Last answer: ${problemWords(answer)}`),
    h("button", { type: "button", onclick: () => retry(record.key) }, `Retry: ${record.label}`),
    h("button", { type: "button", class: "quiet", onclick: () => signed.requests.remove(record.key) }, `Discard: ${record.label}`),
  );
}

function drawAside() {
  const unsettled = signed.requests.all();
  replace(
    at("unsettled"),
    unsettled.length > 0 && [
      h("h2", { tabindex: "-1" }, "Unsettled requests"),
      h("p", { class: "hint" }, "A retry sends the same request with the same key, so nothing is done twice. They are dropped after 24 hours."),
      h("ul", {}, unsettled.map(requestItem)),
    ],
  );
  const things = signed.things.all();
  replace(
    at("things"),
    h("h2", {}, "Your things"),
    things.length === 0 && h("p", {}, "Nothing yet."),
    Object.entries(KINDS).map(([kind, title]) => {
      const of = things.filter((thing) => thing.kind === kind);
      return of.length > 0 && [h("h3", {}, title), h("ul", {}, of.map(thingItem))];
    }),
  );
}

function refusal(answer) {
  if (answer.status === 403 && answer.problem?.code === "unauthorized") {
    return "That isn't the id set up here.";
  }
  if (answer.status === 401) {
    return "This computer isn't set up yet.";
  }
  return problemWords(answer);
}

async function signIn(text, remember, status) {
  const person = text.trim().toUpperCase();
  if (!ID_FORM.test(person)) {
    replace(status, h("p", { role: "alert", class: "problem" }, "That doesn't look like a full id."));
    return;
  }
  const answer = await call(person, api.session());
  if (!answer.ok || answer.data === null) {
    replace(status, h("p", { role: "alert", class: "problem" }, refusal(answer)));
    return;
  }
  const { contract } = answer.data;
  if (contract.api_major !== "v1" || !CONTRACTS.includes(contract.contract_version)) {
    replace(
      status,
      h("p", { role: "alert", class: "problem" }, `This client does not support the Gateway's contract ${contract.contract_version}.`),
    );
    return;
  }
  sessionStorage.setItem(ID_KEY, person);
  if (remember) {
    localStorage.setItem(REMEMBERED_KEY, person);
  } else {
    localStorage.removeItem(REMEMBERED_KEY);
  }
  const store = createStore(await storageKey(person));
  signed = {
    person,
    session: answer.data,
    store,
    listeners: [],
    checked: new Map(),
    erasures: new Set(),
    pending: {},
    view: "author",
  };
  signed.things = createThings({ store, changed });
  signed.requests = createRequests({ store, changed, settled, send: (record) => call(person, record) });
  signed.requests.startup();
  signed.requests.sweep();
  setInterval(() => signed.requests.sweep(), SWEEP_MS);
  await readContext();
  drawHeader();
  replace(at("signin"));
  at("signin").hidden = true;
  at("workbench").hidden = false;
  drawAside();
  show("author");
  at("main").querySelector("h2").focus();
}

function signInForm() {
  const id = h("input", { type: "text", autocomplete: "off", spellcheck: "false", size: "30" });
  const remember = h("input", { type: "checkbox" });
  const element = form(
    "Sign in",
    "Sign in",
    (status) => signIn(id.value, remember.checked, status),
    field("Your id", id, "It is in the file the operator of this host gave you."),
    check("Remember me on this computer", remember),
  );
  replace(at("signin"), element);
}

function start() {
  for (const [view, title] of Object.entries(TITLES)) {
    append(
      at("views"),
      h(
        "button",
        {
          type: "button",
          "data-view": view,
          onclick: () => {
            announce();
            show(view);
            at("main").querySelector("h2").focus();
          },
        },
        title,
      ),
    );
  }
  signInForm();
  const remembered = localStorage.getItem(REMEMBERED_KEY);
  const person = sessionStorage.getItem(ID_KEY) ?? remembered;
  if (person !== null) {
    const status = at("signin").querySelector(".status");
    signIn(person, remembered !== null, status);
  }
}

start();
