// Starts the client: sign-in, navigation, the list of things and the unsettled requests.

import { append, check, field, form, h, replace } from "./dom.js";
import { call, requests as api } from "./gateway.js";
import { createRequests, sweepStores, verdict } from "./requests.js";
import { FEATURES, badge, problemNode, problemWords, stateLine } from "./states.js";
import { createStore, createThings, storageKey } from "./things.js";
import { ID_FORM, RETRY_PROVES_NOTHING, thingKey, thingText } from "./views/shared.js";
import * as author from "./views/author.js";
import * as compare from "./views/compare.js";
import * as finish from "./views/finish.js";
import * as inspect from "./views/inspect.js";
import * as repeat from "./views/repeat.js";
import * as stage from "./views/stage.js";

const VIEWS = { author, stage, compare, inspect, finish, repeat };
const TITLES = { author: "Author", stage: "Stage", compare: "Compare", inspect: "Inspect", finish: "Finish" };
const ID_KEY = "piglor.id";
const REMEMBERED_KEY = "piglor.remembered";
const CONTRACTS = ["1.0.0-draft", "1.0.0"];
const EXPORT_SCHEMA = "urn:pigloros:gateway:v1:schema:export";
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
  ensemble: "Fork comparisons",
  timeline: "Timelines",
  export: "Exports",
  replay: "Replays",
  erasure: "Erasures",
};

const THINGS = {
  room: "Scenario Room",
  preference: "Preference",
  "option-spec": "OptionSpec",
  preview: "Decision Preview",
  ensemble: "Fork comparison",
  timeline: "Timeline",
  export: "export",
  replay: "Replay",
  erasure: "erasure request",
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

// Only the newest read counts: an older one that answers late changes nothing. Returns whether
// this one counted.
async function readContext() {
  signed.contextTurn += 1;
  const turn = signed.contextTurn;
  const answer = await call(signed.person, api.authoringContext());
  if (turn !== signed.contextTurn) {
    return false;
  }
  const read = answer.ok && answer.data !== null;
  signed.context = read ? answer.data : null;
  signed.contextFailure = read ? null : answer;
  noteRedaction(signed.context?.redaction_generation);
  return true;
}

async function reloadContext() {
  // A higher generation has already begun to read everything again, and shows the view itself.
  if (!(await readContext()) || signed.dropping) {
    return;
  }
  show(signed.view);
  const main = at("main");
  (main.querySelector(".context-failure button") ?? main.querySelector("h2")).focus();
}

// A host put back has given no session and no settings, so there is nothing to read again.
async function readAgain() {
  if (signed.session !== null) {
    await readSession();
    await readContext();
  }
}

// What the client does when the Gateway reports that data was erased: every copy it shows is
// dropped and read again, and every stored request body but the erasure's goes.
async function dropCopies(params = {}) {
  // What is shown and held goes before anything is drawn again or asked for.
  signed.drops += 1;
  signed.checked.clear();
  signed.context = null;
  signed.listeners = [];
  // The view left behind must not act on a read that was under way.
  signed.leaving.splice(0).forEach((action) => action());
  replace(at("main"), h("p", {}, "Data was erased. Reading again…"));
  signed.requests.dropAllBut("requestErasure");
  Object.assign(signed.pending, params);
  // One erasure can show itself twice; the second sign only adds to what is shown again.
  if (signed.dropping) {
    return;
  }
  signed.dropping = true;
  // A read made while the generation rose again holds nothing, so it is made once more.
  let generation;
  do {
    generation = signed.redaction;
    await readAgain();
  } while (generation !== signed.redaction);
  signed.dropping = false;
  show(signed.view, signed.pending);
  signed.pending = {};
  drawAside();
  if (document.activeElement === document.body) {
    at("main").querySelector("h2").focus();
  }
  announce("Data was erased. The copies shown here were dropped and read again.");
}

// The last value seen is held in memory only: it is part of an answer, and of the answers the
// contract lets a client keep only what names the things a person made.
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

// A read of one resource. The `generation` of an export is the redaction generation, so a rise
// shows on any read of one.
async function readResource(spec) {
  const answer = await call(signed.person, spec);
  if (answer.data?.schema_id === EXPORT_SCHEMA) {
    noteRedaction(answer.data.generation);
  }
  return answer;
}

// The two signs that the Gateway gives of an erasure, on any read of an erasure.
function erasureRead(erasure, data) {
  noteRedaction(data.redaction_generation);
  const stale = data.acknowledgements.classes.some(
    (each) => each.class === "client-cache-signal" && each.positive > 0,
  );
  if (stale && !signed.erasures.has(erasure)) {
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
    createEnsemble: () => things.add("ensemble", data.request_id),
    submitSimulatedAction: () => things.add("timeline", data.timeline_id),
    createExport: () => things.add("export", data.request_id),
    requestErasure: () => things.add("erasure", data.request_id),
    createReplay: () => things.add("replay", api.replayId(data)),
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
    contextFailure: () => signed.contextFailure,
    reloadContext,
    onLeave: (action) => signed.leaving.push(action),
    signIn: async () => {
      // A sign-in that failed has said why, and that stays.
      if ((await signIn(signed.person, signed.remember, at("announce"))) && signed.view === "repeat") {
        announce("The host still asks for the erasure.");
      }
    },
    things: signed.things,
    requests: signed.requests,
    read: readResource,
    onChange: (listener) => signed.listeners.push(listener),
    erasureRead,
  };
}

function show(view, params) {
  signed.view = view;
  signed.listeners = [];
  signed.leaving.splice(0).forEach((action) => action());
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

function drawAccount() {
  replace(
    at("account"),
    h("p", {}, `Signed in, acting as the id ending in ${signed.person.slice(-6)}.`),
    h("button", { type: "button", class: "quiet", onclick: () => leave(false) }, "Sign out"),
    h("button", { type: "button", class: "quiet", id: "forget-me", onclick: askForget }, "Forget me"),
    h("div", { id: "forget" }),
  );
}

function drawHeader() {
  drawAccount();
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
    h("button", { type: "button", class: "quiet", id: "keep-list", onclick: keepList }, "Keep my list"),
  );
  // The button that removes nothing takes the focus.
  at("keep-list").focus();
}

function keepList() {
  replace(at("forget"));
  at("forget-me").focus();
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
      return badge(data.state);
  }
}

const READS = {
  room: ({ id, revision }) => api.room(id, revision),
  preference: ({ id, revision }) => api.preference(id, revision),
  "option-spec": ({ id, revision }) => api.optionSpec(id, revision),
  preview: ({ id }) => api.preview(id),
  ensemble: ({ id }) => api.ensemble(id),
  timeline: ({ id }) => api.events(id, 0),
  export: ({ id }) => api.export(id),
  replay: ({ id }) => api.replay(id),
  erasure: ({ id }) => api.erasure(id),
};

async function checkThing(thing, place) {
  const { things, checked, drops } = signed;
  const answer = await readResource(READS[thing.kind](thing));
  // An erasure showed itself while this was read, so the answer may hold what is erased.
  if (signed.drops !== drops) {
    return;
  }
  if (thing.kind === "erasure" && answer.ok && answer.data !== null) {
    erasureRead(thing.id, answer.data);
  }
  const found =
    answer.ok && answer.data !== null
      ? h("p", {}, summary(thing.kind, answer.data))
      : problemNode(answer);
  checked.set(`${thing.kind}:${thingKey(thing)}`, found);
  replace(place, found);
  things.mark(thing.kind, thing.id, thing.revision, answer.problem?.code);
}

// A button of the side panel. The panel is drawn again on every change, so each button has a
// name by which the focus finds it again.
function asideButton(name, props, words) {
  return h("button", { type: "button", "data-focus": name, ...props }, words);
}

function thingItem(thing) {
  const place = h("div", { role: "status" }, signed.checked.get(`${thing.kind}:${thingKey(thing)}`));
  return h(
    "li",
    { "data-kind": thing.kind },
    h("span", { class: "id" }, thingText(thing)),
    h("span", { class: "hint" }, ` made ${new Date(thing.madeAt).toLocaleString()}`),
    asideButton(
      `check:${thing.kind}:${thingKey(thing)}`,
      {
        class: "quiet",
        "aria-label": `Check ${THINGS[thing.kind]} ${thingText(thing)}`,
        onclick: () => checkThing(thing, place),
      },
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
  // The same request is never sent again, so there is nothing to retry.
  const resendable = record.code !== "unsupported-version";
  return h(
    "li",
    {},
    h("strong", {}, record.label),
    h("span", { class: "hint" }, ` first sent ${new Date(record.madeAt).toLocaleString()}`),
    stateLine(state),
    record.code && h("p", {}, `Last answer: ${problemWords(answer)}`),
    state === "unknown" && record.tries > 1 && record.code && verdict(answer) !== "unknown" &&
      h("p", { class: "hint" }, RETRY_PROVES_NOTHING),
    resendable
      ? asideButton(`retry:${record.key}`, { onclick: () => retry(record.key) }, `Retry: ${record.label}`)
      : h("p", { class: "hint" }, "There is nothing to retry. It is kept here until you discard it."),
    asideButton(
      `discard:${record.key}`,
      { class: "quiet", onclick: () => signed.requests.remove(record.key) },
      `Discard: ${record.label}`,
    ),
  );
}

function drawAside() {
  const focused = document.activeElement?.closest("aside") ? document.activeElement.dataset.focus : undefined;
  // A host put back offers only the erasure: that request, and no list of things.
  const repeating = signed.session === null;
  const unsettled = signed.requests.all().filter((record) => !repeating || record.op === "requestErasure");
  replace(
    at("unsettled"),
    unsettled.length > 0 && [
      h("h2", { tabindex: "-1", "data-focus": "unsettled" }, "Unsettled requests"),
      h("p", { class: "hint" }, "A retry sends exactly the same request again, so nothing is done twice. They are dropped after 24 hours."),
      h("ul", {}, unsettled.map(requestItem)),
    ],
  );
  const things = signed.things.all();
  replace(
    at("things"),
    !repeating && [
      h("h2", { tabindex: "-1", "data-focus": "things" }, "Your things"),
      things.length === 0 && h("p", {}, "Nothing yet."),
      Object.entries(KINDS).map(([kind, title]) => {
        const of = things.filter((thing) => thing.kind === kind);
        return of.length > 0 && [h("h3", {}, title), h("ul", {}, of.map(thingItem))];
      }),
    ],
  );
  if (focused !== undefined) {
    // What had the focus may be gone: then its list's heading takes it, or the next one.
    const targets = [...document.querySelectorAll("aside [data-focus]")];
    const find = (name) => targets.find((each) => each.dataset.focus === name);
    (find(focused) ?? find("unsettled") ?? find("things") ?? at("main").querySelector("h2")).focus();
  }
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
  // A host that was put back refuses even this until an erasure is asked for again, so only
  // the erasure is offered. The Gateway has not checked the id then, so it is not kept.
  const repeating = answer.problem?.code === "erasure-repeat-required";
  if (!repeating) {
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
  }
  replace(status);
  const store = createStore(await storageKey(person));
  signed = {
    person,
    remember,
    session: repeating ? null : answer.data,
    context: null,
    contextFailure: null,
    contextTurn: 0,
    store,
    listeners: [],
    leaving: [],
    checked: new Map(),
    erasures: new Set(),
    drops: 0,
    pending: {},
    view: repeating ? "repeat" : "author",
  };
  signed.things = createThings({ store, changed });
  signed.requests = createRequests({ store, changed, settled, send: (record) => call(person, record) });
  signed.requests.startup();
  if (repeating) {
    drawAccount();
  } else {
    await readContext();
    drawHeader();
  }
  replace(at("signin"));
  at("signin").hidden = true;
  at("workbench").hidden = false;
  at("views").hidden = repeating;
  drawAside();
  show(signed.view);
  at("main").querySelector("h2").focus();
  return true;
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
  // Also before anyone signs in, and whoever stored the body.
  const sweep = () => sweepStores() && changed();
  sweep();
  setInterval(sweep, SWEEP_MS);
  signInForm();
  const remembered = localStorage.getItem(REMEMBERED_KEY);
  const person = sessionStorage.getItem(ID_KEY) ?? remembered;
  if (person !== null) {
    const status = at("signin").querySelector(".status");
    signIn(person, remembered !== null, status);
  }
}

start();
