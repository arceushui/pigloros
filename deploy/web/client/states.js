// Every state and problem code in plain words. A state is told apart by its words and its
// symbol, never by colour alone.

import { h } from "./dom.js";

// The permissions each part of the client needs, which its manifest lists.
export const FEATURES = [
  ["Your session", ["session.read"]],
  ["Scenario Rooms", ["scenario-room.create", "scenario-room.derive", "scenario-room.read"]],
  ["Preferences", ["preference.create", "preference.read"]],
  ["OptionSpecs", ["option-spec.create", "option-spec.read"]],
  ["Decision Previews", ["decision-preview.create", "decision-preview.read"]],
  ["Simulated actions", ["world.action.v1.submit"]],
  ["The world stage", ["timeline.events.read", "timeline.projection.read"]],
  ["Comparing Forks", ["ensemble.create", "ensemble.read"]],
  ["Preview evidence", ["preview-evidence.read"]],
  ["Export", ["export.create", "export.read", "export.member.read"]],
  ["Replay", ["replay.create", "replay.read"]],
  ["Taking back consent", ["consent.revoke"]],
  ["Erasure", ["erasure.request", "erasure.read"]],
];

export const STATES = {
  submitted: ["↑", "Submitted", "Sent to the Gateway, or waiting for its word. Nothing is promised yet."],
  admitted: ["◔", "Admitted", "The Gateway accepted the request. Nothing is committed yet."],
  committed: ["■", "Committed", "Recorded as an Event with a place in a Timeline."],
  projected: ["▦", "Projected", "The Projection has folded the Timeline up to this Event."],
  complete: ["✓", "Complete", "Finished."],
  exported: ["✓", "Complete", "The export is ready."],
  degraded: ["◐", "Degraded", "Part of it is erased or withheld, so it shows less than before."],
  forking: ["⑂", "Forking", "The Fork exists and is still being computed."],
  incomplete: ["◌", "Incomplete", "It stopped before the end."],
  failed: ["✕", "Failed", "It did not succeed. Nothing will finish it."],
  rejected: ["⊘", "Rejected", "Refused. Nothing was changed."],
  unknown: ["?", "Outcome unknown", "We don't know if that went through."],
  "not-sent": ["⚠", "Not sent", "The Gateway was not reached. Nothing was sent."],
  later: ["⏸", "Refused for now", "It was not done. The same request may work later."],
  refused: ["⊘", "Refused", "It was not done."],
  blocked: [
    "⏸",
    "Waiting for an earlier request",
    "Retry or discard the unsettled request first. This one was not sent.",
  ],
  authorized: ["◔", "Authorized", "The erasure was authorized."],
  "access-frozen": ["❄", "Access frozen", "The data can no longer be used. It is not erased yet."],
  "destruction-dispatched": ["↻", "Destruction dispatched", "The order to destroy the data was sent."],
  "awaiting-acknowledgements": ["…", "Awaiting acknowledgements", "Waiting for each holder to confirm."],
  "partial-failure": ["◑", "Partial failure", "Erased where the host can prove it. Not every copy can be proven gone."],
};

export function badge(state) {
  const [symbol, label] = STATES[state] ?? ["?", `Unknown state: ${state}`];
  return h(
    "span",
    { class: "badge", "data-state": state },
    h("span", { "aria-hidden": "true" }, symbol),
    ` ${label}`,
  );
}

export function meaning(state) {
  return STATES[state]?.[2] ?? "This client does not know this state.";
}

export function stateLine(state) {
  return h("p", { class: "state-line" }, badge(state), " ", meaning(state));
}

export const PROBLEMS = {
  "invalid-request": "The Gateway could not read the request. Check what you typed.",
  "unsupported-version":
    "The Gateway does not support this version of the request. This browser will not send that same request again.",
  "incompatible-profile": "This Gateway is not set up to do this.",
  unauthenticated: "This computer isn't set up yet, or your sign-in is not accepted.",
  unauthorized: "You are not allowed to do this.",
  "consent-invalid": "No consent of yours covers this.",
  revoked: "The consent or permission for this was taken back.",
  deleted: "This was erased.",
  "not-found-or-unavailable": "Not found, or not available to you.",
  "admission-rejected": "The Gateway refused the content. Check what you typed.",
  "approval-rejected": "The simulated action was checked and not approved.",
  "append-conflict": "Something changed in between. Read it again, then try again.",
  "idempotency-conflict": "This request key was already used for another request.",
  "artifact-missing": "A needed file is missing.",
  "artifact-untrusted": "A needed file is not trusted.",
  "replay-claim-insufficient": "What is left is not enough to Replay this.",
  "dependency-graph-incomplete": "Not every input of the simulation is known, so it cannot run.",
  "mixed-fork-generation": "The Forks changed while they were read. Read again from the start.",
  "counterfactual-incomplete": "The Forks have not finished, or none finished.",
  "resource-limit-exceeded": "A limit was reached.",
  "temporarily-unavailable": "The Gateway cannot do this now.",
  "internal-safe-failure": "The Gateway failed and stopped safely.",
  "erasure-scope-retained": "That kind of data is always kept, so it cannot be erased.",
  "erasure-scope-too-large": "There is too much data to erase in one request.",
  "erasure-quota-exhausted": "No more erasure requests are possible on this host.",
  "erasure-admissions-closed": "The operator has closed new erasure requests.",
  "origin-refused": "The request did not come from this page, so it was refused.",
  "preview-not-ready": "The Decision Preview is not ready.",
  "erasure-repeat-required":
    "This host was put back to an older copy. An erasure has to be requested again before anything else works.",
  "gateway-not-reached": "The Gateway was not reached.",
  "gateway-outcome-unknown": "Sent, but no answer. We don't know if that went through.",
};

// The words for an answer that is not a success. A code this client does not know is read by
// its status and whether it may be retried.
export function problemWords(answer) {
  if (answer.unsent) {
    return "Not sent: the Gateway already refused this same request as a version it does not support.";
  }
  if (answer.status === 0) {
    return "The web server did not answer. It may be stopped, or the connection was lost.";
  }
  if (answer.problem === null) {
    return `The server gave an answer this client cannot read (status ${answer.status}).`;
  }
  const { code, retryable } = answer.problem;
  if (Object.hasOwn(PROBLEMS, code)) {
    return PROBLEMS[code];
  }
  const later = retryable ? "It may work later." : "The same request will not work.";
  return `The Gateway refused this with status ${answer.status}. ${later}`;
}

export function problemNode(answer) {
  return h(
    "p",
    { class: "problem", role: "alert" },
    h("span", { "aria-hidden": "true" }, "⚠ "),
    problemWords(answer),
    answer.problem && h("span", { class: "hint" }, ` (code: ${answer.problem.code})`),
  );
}

// Why something that was admitted failed later.
const FAILURES = {
  "input-deleted": "Something it was made from was erased.",
  "input-changed": "Something it was made from has changed.",
};

export function failureNode({ code }) {
  return h(
    "p",
    { class: "problem" },
    "It failed. ",
    FAILURES[code] ?? PROBLEMS[code] ?? "This client does not know why.",
    h("span", { class: "hint" }, ` (code: ${code})`),
  );
}

export const REPLAY_CLAIMS = {
  exact: "exact",
  "exact-authoritative-with-redacted-views": "exact, with some views redacted",
  "structural-only": "structure only",
  "unverifiable-artifacts-missing": "cannot be verified, parts are missing",
  "incompatible-profile": "incompatible profile",
};

export const VERIFICATION = {
  "verified-exact": "reproduced exactly.",
  diverged: "not reproduced: the Replay gave different results.",
  "invalid-manifest": "not verified: nothing was run, because the export's manifest was not accepted.",
  "unverifiable-artifacts-missing": "not verified: parts are missing.",
  "incompatible-profile": "not verified: the profile is incompatible.",
  "resource-limit-exceeded": "not verified: a limit was reached.",
};

export const WITHHELD = {
  unknown: "unknown",
  unauthorized: "you may not see it",
  revoked: "consent taken back",
  deleted: "erased",
  unavailable: "not available",
};

const WITHHELD_MEMBERS = [
  [/^\/recommendation$/, () => "The Recommendation"],
  [/^\/last_action$/, () => "The last simulated action"],
  [/^\/reactions$/, () => "The reactions"],
  [/^\/knowledge$/, () => "What the areas knew"],
  [/^\/members\/(\d+)\//, ([, position], members) => `Export member ${members?.[position]?.index ?? position}`],
  [/^\/entries\/(\d+)\//, ([, entry]) => `The value of Projection entry ${Number(entry) + 1}`],
];

function memberWords(pointer, members) {
  for (const [form, words] of WITHHELD_MEMBERS) {
    const found = form.exec(pointer);
    if (found) {
      return words(found, members);
    }
  }
  return `Another part (${pointer})`;
}

// `members` is the page of an export, whose pointers count by place in it.
export function withheldNode(availability, members) {
  const withheld = availability?.withheld ?? [];
  return (
    withheld.length > 0 &&
    h(
      "div",
      {},
      h("p", {}, badge("degraded"), " Not everything is shown:"),
      h(
        "ul",
        {},
        withheld.map(({ member, reason }) => h("li", {}, `${memberWords(member, members)}: ${WITHHELD[reason] ?? reason}`)),
      ),
    )
  );
}

// What the contract names by code, in words. A name this client does not know is shown as it is.
export const MEMBER_KINDS = {
  "repro-manifest": "List of contents",
  events: "Events",
  revisions: "Preferences and OptionSpecs",
  projections: "Projections",
  trace: "Trace",
  calibration: "Calibration",
  ensemble: "Requests and results of Forks",
};

export const MEMBER_STATES = {
  none: "nothing removed",
  "redacted-views": "some views redacted",
  "structural-only": "structure only",
  "evidence-missing": "evidence is missing",
};

export const HOLDERS = {
  "artifact-store": "Stored files",
  "client-cache-signal": "Copies held by apps like this one",
  "export-recipient": "Exports handed out",
  "gateway-revision": "Preferences and OptionSpecs",
  "key-registry": "Encryption keys",
  "local-backup-inventory": "Backups",
  "local-replica": "Other copies on this host",
  "managed-report": "Reports the host keeps",
  "timeline-payload": "Event contents",
};

export const RETAINED = {
  "public-record": "public records",
  aggregate: "combined statistics",
  "structural-audit-metadata": "the bare structure of the audit record",
};

export const words = (table, name) => (Object.hasOwn(table, name) ? table[name] : name);

const CALIBRATION_UNAVAILABLE = {
  "no-resolved-predictions": "no prediction has been resolved yet",
  erased: "it was erased",
  "profile-excludes-calibration": "this execution profile does not include it",
};

export function calibrationWords(calibration) {
  const share = (micro) => (micro / 1_000_000).toFixed(3);
  if (calibration?.status === "reported") {
    return (
      `reported for ${calibration.population} by ${calibration.method}: ` +
      `Brier score ${share(calibration.brier_micro)}, calibration error ${share(calibration.ece_micro)}. ` +
      `Limitations: ${calibration.limitations.join("; ")}`
    );
  }
  if (calibration?.status === "insufficient-evidence") {
    return (
      `not enough evidence: ${calibration.observed_samples} resolved predictions ` +
      `of the ${calibration.minimum_samples} needed.`
    );
  }
  const why = words(CALIBRATION_UNAVAILABLE, calibration?.reason ?? "nothing has measured how well this fits");
  return `not available: ${why}.`;
}

export function uncertaintyWords(uncertainty) {
  if (uncertainty.status === "reported") {
    return (
      `${(uncertainty.spread_micro / 1_000_000).toFixed(3)} spread over ` +
      `${uncertainty.ensemble_size} runs, by ${uncertainty.method}.`
    );
  }
  return uncertainty.status === "insufficient-evidence" ? "not enough evidence." : "not available.";
}
