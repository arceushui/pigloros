// The only module that talks to the Gateway. Every other module asks it.

import { blake3Hex } from "./starter-worlds/blake3.js";

const API = "/v1";
// The web server waits 60 seconds for the Gateway, so a longer silence is the server's.
const TIMEOUT_MS = 70000;
// A request the Gateway answered `unsupported-version` is never sent again, by anyone who uses
// this browser. Only a digest of its method, target and body is kept.
const REFUSED = "piglor.unsupported.";

function refusedKey({ method = "GET", path, body = null }) {
  return REFUSED + blake3Hex(new TextEncoder().encode(JSON.stringify([method, path, body])));
}

// The refusal of a request that is not sent, because the same one was refused before.
function refusedBefore() {
  const problem = { code: "unsupported-version", retryable: false };
  return { status: 400, ok: false, data: null, problem, unsent: true };
}

// Sends one request as `actor`, once. A lost connection or a timeout answers status 0.
export async function call(actor, request) {
  const refused = refusedKey(request);
  if (localStorage.getItem(refused) !== null) {
    return refusedBefore();
  }
  const headers = { "x-piglor-actor-entity": actor };
  if (request.key !== undefined) {
    headers["Idempotency-Key"] = request.key;
  }
  if (request.body !== undefined) {
    headers["content-type"] = "application/json";
  }
  let response;
  let blob;
  try {
    response = await fetch(API + request.path, {
      method: request.method ?? "GET",
      headers,
      body: request.body,
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    blob = await response.blob();
  } catch {
    return { status: 0, ok: false, data: null, problem: null };
  }
  const answer = { status: response.status, ok: response.ok, data: null, problem: null };
  if (response.ok && request.binary) {
    answer.data = blob;
    return answer;
  }
  const body = parse(await blob.text());
  if (response.ok) {
    answer.data = body;
  } else if (typeof body?.code === "string") {
    answer.problem = body;
    if (body.code === "unsupported-version") {
      localStorage.setItem(refused, "");
    }
  }
  return answer;
}

function parse(text) {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

const id = encodeURIComponent;

function get(path) {
  return { path };
}

// A change. `op` says what it makes, so that a later retry is read the same way.
function post(op, path, body) {
  return { op, method: "POST", path, body };
}

function json(op, path, value) {
  return post(op, path, JSON.stringify(value));
}

export const requests = {
  session: () => get("/session"),
  authoringContext: () => get("/authoring-context"),
  room: (room, revision) => get(`/scenario-rooms/${id(room)}/revisions/${id(revision)}`),
  createRoom: (descriptor) => json("createScenarioRoom", "/scenario-rooms", { descriptor }),
  deriveRoom: (room, parent_revision, descriptor) =>
    json("deriveScenarioRoomRevision", `/scenario-rooms/${id(room)}/revisions`, {
      parent_revision,
      descriptor,
    }),
  preference: (preference, revision) => get(`/preferences/${id(preference)}/revisions/${id(revision)}`),
  createPreference: (value) => json("createPreference", "/preferences", value),
  optionSpec: (option, revision) => get(`/option-specs/${id(option)}/revisions/${id(revision)}`),
  createOptionSpec: (value) => json("createOptionSpec", "/option-specs", value),
  preview: (preview) => get(`/decision-previews/${id(preview)}`),
  createPreview: (value) => json("createDecisionPreview", "/decision-previews", value),
  submitAction: (preview, action) =>
    post("submitSimulatedAction", `/decision-previews/${id(preview)}/actions`, actionBody(action)),
  createEnsemble: (preview, value) =>
    json("createEnsemble", `/decision-previews/${id(preview)}/ensembles`, value),
  ensemble: (ensemble) => get(`/ensembles/${id(ensemble)}`),
  evidence: (preview, ensemble, cursor, knowledgeCursor) => {
    const query = [
      ["ensemble_id", ensemble],
      ["cursor", cursor],
      ["knowledge_cursor", knowledgeCursor],
    ]
      .filter(([, value]) => value)
      .map(([name, value]) => `${name}=${id(value)}`)
      .join("&");
    return get(`/decision-previews/${id(preview)}/evidence${query && `?${query}`}`);
  },
  events: (timeline, from) => get(`/timelines/${id(timeline)}/events?from_seq=${id(from)}&limit=100`),
  projection: (timeline) => get(`/timelines/${id(timeline)}/projection`),
  // With `continue_from`, the next volume of that export's series.
  createExport: (include, continue_from) =>
    json("createExport", "/me/exports", {
      schema_version: 1,
      include,
      external_copy_acknowledged: true,
      continue_from,
    }),
  export: (exported, cursor) =>
    get(`/me/exports/${id(exported)}${cursor ? `?cursor=${id(cursor)}` : ""}`),
  exportMember: (exported, index) => ({
    path: `/me/exports/${id(exported)}/members/${id(index)}`,
    binary: true,
  }),
  // Only a recorded Replay with the `replay-v1` profile is served.
  createReplay: (export_id, expected_manifest_digest, timeline_id, minimum_replay_claim) =>
    json("createReplay", "/replays", {
      export_id,
      expected_manifest_digest,
      timeline_id,
      reproducibility_class: "recorded-replay",
      profile_id: "replay-v1",
      minimum_replay_claim,
    }),
  replay: (replay) => get(`/replays/${id(replay)}`),
  // A Replay is named by the last part of its receipt's `operation_url`.
  replayId: (receipt) => receipt.operation_url.split("/").pop(),
  revokeConsent: (consent_ref) => json("revokeConsent", "/me/consent-revocations", { consent_ref }),
  requestErasure: (scope) =>
    json("requestErasure", "/me/erasures", { scope, impact_acknowledged: true }),
  erasure: (erasure) => get(`/me/erasures/${id(erasure)}`),
};

// The contract wants `params` as floating point numbers, and `catalogue_version` and `tick`
// may be larger than a JavaScript number holds, so the body is written as text.
function actionBody({ actor, body, kind, x, z, catalogueVersion, tick, observedSeq }) {
  const number = (value) => {
    const text = JSON.stringify(value);
    return /[.e]/.test(text) ? text : `${text}.0`;
  };
  const quoted = JSON.stringify;
  return (
    `{"entity_id":${quoted(actor)},"event_type":"world.action.v1",` +
    `"capability":"world.action.v1.submit","payload":{"actor_entity_id":${quoted(actor)},` +
    `"body_entity_id":${quoted(body)},"action_kind":${quoted(kind)},` +
    `"params":[${number(x)},${number(z)}],"action_scope":0,` +
    `"catalogue_version":${catalogueVersion},"tick":${tick}},"observed_seq":${observedSeq}}`
  );
}
