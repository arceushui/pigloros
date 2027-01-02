// Client-side validation, disclosure, and AST-only review helpers for the local authoring helper.

import { check, field, h, replace, select } from "./dom.js";
import { fromMicro } from "./views/shared.js";

export const MAX_USER_TEXT_BYTES = 65_536;
export const BROWSER_TOKEN_KEY = "piglor.authoring.token";

const ALLOWED_EXTENSIONS = [".txt", ".md", ".markdown"];
const HEX64 = /^[0-9a-f]{64}$/;
const PARTICIPANT_KINDS = new Set(["persona", "agent", "society", "world-body"]);
const MICRO_BOUND = 1_000_000;
const MAX_U32 = 4_294_967_295;
const MAX_TICKS = 65_535;
const MAX_WARNING_BYTES = 256;

const BUNDLE_KEYS = new Set([
  "schema_version",
  "source_kind",
  "template_digest",
  "preference_draft",
  "option_spec_drafts",
  "scenario_room_draft",
  "warnings",
]);
const PARENT_KEYS = new Set(["id", "revision"]);
const PREFERENCE_KEYS = new Set(["schema_version", "weights", "parent"]);
const WEIGHT_KEYS = new Set(["dimension", "weight_micro"]);
const OPTION_SPEC_KEYS = new Set(["schema_version", "options", "parent"]);
const OPTION_KEYS = new Set(["key", "label", "tags", "lean_hint_micro", "coordinates"]);
const COORDINATES_KEYS = new Set(["x_micro", "z_micro"]);
const ROOM_DRAFT_KEYS = new Set(["descriptor"]);
const DESCRIPTOR_KEYS = new Set([
  "schema_version",
  "tick_duration_ms",
  "max_ticks",
  "scheduler_seed",
  "scheduler_policy",
  "intervention_policy",
  "plugins",
  "rules",
  "participants",
  "initial_conditions",
  "governance_ref",
  "privacy_export_ref",
]);
const PLUGIN_KEYS = new Set(["plugin_id", "version"]);
const RULE_KEYS = new Set(["rule_id", "value_micro"]);
const PARTICIPANT_KEYS = new Set(["entity_id", "kind"]);
const CONDITION_KEYS = new Set(["entity_id", "dimension", "value_micro"]);

const AUTHORING_PROBLEMS = {
  "air-gapped-hosted-refused":
    "Hosted authoring is prohibited in Air-Gapped mode. Configure a local loopback authoring server, or use starter worlds and manual forms.",
  "disclosure-ack-required":
    "Hosted authoring requires your explicit disclosure confirmation for this provider before sending text.",
  "daily-spend-cap-exceeded":
    "The daily spend cap for hosted authoring has been reached. Try again after the UTC day rolls over or adjust the local cap.",
  "schema-validation-failed":
    "The model output did not match the strict Scenario Room, Preference, and OptionSpec schemas and was rejected.",
  "url-disallowed":
    "External URLs are disallowed when strict URL rejection is enabled. Remove URLs or uncheck strict URL rejection.",
  "input-too-large": "The input exceeds the 65,536-byte UTF-8 authoring limit.",
  "invalid-input":
    "The input contains unsupported content (such as binary bytes, raw HTML/SVG, or hidden directional control characters).",
  "missing-governance-record": "This host has no governance record, so a Scenario Room draft cannot be bound.",
  "missing-consent": "No granted consent is available on this session to bind a Scenario Room draft.",
  "provider-unavailable": "The configured authoring provider is unavailable.",
  "provider-timeout": "The authoring provider did not finish within the timeout.",
  "output-too-large": "The authoring provider response exceeded the maximum size limit.",
  "ledger-corrupt": "The local spend ledger could not be verified and failed closed.",
  "ledger-clock-regression": "The local spend ledger detected a backwards clock jump and failed closed.",
  "origin-refused": "The request did not come from this page, so it was refused.",
  unauthenticated: "The browser authoring session is not authenticated. Reconnect with a fresh bootstrap code.",
  unauthorized: "This authoring token is not authorized for the requested action.",
};

export function loadBrowserToken() {
  try {
    return sessionStorage.getItem(BROWSER_TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function saveBrowserToken(token) {
  try {
    sessionStorage.setItem(BROWSER_TOKEN_KEY, token);
    return true;
  } catch {
    return false;
  }
}

export function clearBrowserToken() {
  try {
    sessionStorage.removeItem(BROWSER_TOKEN_KEY);
  } catch {
    // Ignore storage unavailability on teardown.
  }
}

export function utf8ByteLength(text) {
  return new TextEncoder().encode(text).length;
}

export function validateUserText(text) {
  if (typeof text !== "string" || text.trim().length === 0) {
    return { ok: false, message: "Enter a plain-language description or load a UTF-8 .txt/.md document first." };
  }
  if (text.includes("\0")) {
    return { ok: false, message: "NUL bytes are not allowed in authoring text." };
  }
  const bytes = utf8ByteLength(text);
  if (bytes > MAX_USER_TEXT_BYTES) {
    return {
      ok: false,
      message: `Authoring text is ${bytes} UTF-8 bytes, exceeding the ${MAX_USER_TEXT_BYTES}-byte limit.`,
    };
  }
  return { ok: true, bytes };
}

export function decodeUploadedDocument(fileName, buffer) {
  const lower = String(fileName ?? "").toLowerCase();
  if (!ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
    return { ok: false, message: "Only plain UTF-8 .txt and .md documents are supported." };
  }
  const bytes = new Uint8Array(buffer);
  if (bytes.byteLength === 0) {
    return { ok: false, message: "The selected document is empty." };
  }
  if (bytes.byteLength > MAX_USER_TEXT_BYTES) {
    return {
      ok: false,
      message: `The selected document is ${bytes.byteLength} bytes, exceeding the ${MAX_USER_TEXT_BYTES}-byte limit.`,
    };
  }
  if (bytes.includes(0)) {
    return { ok: false, message: "Binary files and NUL bytes are not supported." };
  }
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { ok: true, text, bytes: bytes.byteLength };
  } catch {
    return { ok: false, message: "The selected document is not valid UTF-8 text." };
  }
}

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasOnlyKeys(obj, allowed) {
  return Object.keys(obj).every((key) => allowed.has(key));
}

function isFiniteInt(value) {
  return typeof value === "number" && Number.isInteger(value) && Number.isSafeInteger(value);
}

function inRangeInt(value, min, max) {
  return isFiniteInt(value) && value >= min && value <= max;
}

function nonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

export function validHostedDisclosure(disclosure) {
  if (!isPlainObject(disclosure)) {
    return null;
  }
  const fields = ["vendor_id", "endpoint_origin", "model_id", "vendor_terms_digest"];
  for (const name of fields) {
    if (!nonEmptyString(disclosure[name])) {
      return null;
    }
  }
  return {
    vendor_id: disclosure.vendor_id,
    endpoint_origin: disclosure.endpoint_origin,
    model_id: disclosure.model_id,
    vendor_terms_digest: disclosure.vendor_terms_digest,
  };
}

function validOptionalParent(parent) {
  return (
    parent === undefined ||
    (isPlainObject(parent) &&
      hasOnlyKeys(parent, PARENT_KEYS) &&
      nonEmptyString(parent.id) &&
      inRangeInt(parent.revision, 1, MAX_U32))
  );
}

function validPreferenceDraft(pref) {
  if (
    !isPlainObject(pref) ||
    !hasOnlyKeys(pref, PREFERENCE_KEYS) ||
    pref.schema_version !== 1 ||
    !validOptionalParent(pref.parent)
  ) {
    return false;
  }
  if (!Array.isArray(pref.weights) || pref.weights.length < 1 || pref.weights.length > 64) {
    return false;
  }
  return pref.weights.every(
    (weight) =>
      isPlainObject(weight) &&
      hasOnlyKeys(weight, WEIGHT_KEYS) &&
      nonEmptyString(weight.dimension) &&
      inRangeInt(weight.weight_micro, -MICRO_BOUND, MICRO_BOUND),
  );
}

function validOption(opt) {
  if (!isPlainObject(opt) || !hasOnlyKeys(opt, OPTION_KEYS)) {
    return false;
  }
  if (!nonEmptyString(opt.key) || !nonEmptyString(opt.label)) {
    return false;
  }
  if (!Array.isArray(opt.tags) || !opt.tags.every((tag) => typeof tag === "string")) {
    return false;
  }
  if (opt.lean_hint_micro !== undefined && !inRangeInt(opt.lean_hint_micro, -MICRO_BOUND, MICRO_BOUND)) {
    return false;
  }
  if (opt.coordinates !== undefined) {
    if (
      !isPlainObject(opt.coordinates) ||
      !hasOnlyKeys(opt.coordinates, COORDINATES_KEYS) ||
      !isFiniteInt(opt.coordinates.x_micro) ||
      !isFiniteInt(opt.coordinates.z_micro)
    ) {
      return false;
    }
  }
  return true;
}

function validOptionSpecDraft(spec) {
  return (
    isPlainObject(spec) &&
    hasOnlyKeys(spec, OPTION_SPEC_KEYS) &&
    spec.schema_version === 1 &&
    validOptionalParent(spec.parent) &&
    Array.isArray(spec.options) &&
    spec.options.length >= 2 &&
    spec.options.length <= 16 &&
    spec.options.every(validOption)
  );
}

function validScenarioRoomDraft(roomDraft) {
  if (!isPlainObject(roomDraft) || !hasOnlyKeys(roomDraft, ROOM_DRAFT_KEYS)) {
    return false;
  }
  const d = roomDraft.descriptor;
  if (!isPlainObject(d) || !hasOnlyKeys(d, DESCRIPTOR_KEYS) || d.schema_version !== 1) {
    return false;
  }
  if (
    !inRangeInt(d.tick_duration_ms, 1, MAX_U32) ||
    !inRangeInt(d.max_ticks, 1, MAX_TICKS) ||
    typeof d.scheduler_seed !== "string" ||
    !HEX64.test(d.scheduler_seed) ||
    !inRangeInt(d.scheduler_policy, 0, 255) ||
    (d.intervention_policy !== 0 && d.intervention_policy !== 1) ||
    !nonEmptyString(d.governance_ref) ||
    !nonEmptyString(d.privacy_export_ref)
  ) {
    return false;
  }
  if (
    !Array.isArray(d.plugins) ||
    d.plugins.length < 1 ||
    d.plugins.length > 32 ||
    !d.plugins.every(
      (plugin) =>
        isPlainObject(plugin) &&
        hasOnlyKeys(plugin, PLUGIN_KEYS) &&
        nonEmptyString(plugin.plugin_id) &&
        nonEmptyString(plugin.version),
    )
  ) {
    return false;
  }
  if (
    !Array.isArray(d.rules) ||
    d.rules.length > 64 ||
    !d.rules.every(
      (rule) =>
        isPlainObject(rule) &&
        hasOnlyKeys(rule, RULE_KEYS) &&
        nonEmptyString(rule.rule_id) &&
        isFiniteInt(rule.value_micro),
    )
  ) {
    return false;
  }
  if (
    !Array.isArray(d.participants) ||
    d.participants.length < 1 ||
    d.participants.length > 64 ||
    !d.participants.every(
      (part) =>
        isPlainObject(part) &&
        hasOnlyKeys(part, PARTICIPANT_KEYS) &&
        nonEmptyString(part.entity_id) &&
        PARTICIPANT_KINDS.has(part.kind),
    )
  ) {
    return false;
  }
  return (
    Array.isArray(d.initial_conditions) &&
    d.initial_conditions.length <= 64 &&
    d.initial_conditions.every(
      (cond) =>
        isPlainObject(cond) &&
        hasOnlyKeys(cond, CONDITION_KEYS) &&
        nonEmptyString(cond.entity_id) &&
        nonEmptyString(cond.dimension) &&
        isFiniteInt(cond.value_micro),
    )
  );
}

export function validateDraftBundle(bundle) {
  if (!isPlainObject(bundle) || !hasOnlyKeys(bundle, BUNDLE_KEYS)) {
    return { ok: false, message: "The authoring helper returned an invalid or non-closed draft bundle." };
  }
  if (bundle.schema_version !== 1 || bundle.source_kind !== "nl-draft" || bundle.template_digest !== null) {
    return { ok: false, message: "The draft bundle header did not match expected nl-draft v1 provenance." };
  }
  if (!validPreferenceDraft(bundle.preference_draft)) {
    return { ok: false, message: "The draft bundle is missing a valid closed Preference draft." };
  }
  if (
    !Array.isArray(bundle.option_spec_drafts) ||
    bundle.option_spec_drafts.length < 1 ||
    bundle.option_spec_drafts.length > 8 ||
    !bundle.option_spec_drafts.every(validOptionSpecDraft)
  ) {
    return { ok: false, message: "The draft bundle must include between 1 and 8 valid closed OptionSpec drafts." };
  }
  if (!validScenarioRoomDraft(bundle.scenario_room_draft)) {
    return { ok: false, message: "The draft bundle is missing a valid closed Scenario Room descriptor." };
  }
  if (
    !Array.isArray(bundle.warnings) ||
    bundle.warnings.length > 16 ||
    !bundle.warnings.every((item) => {
      if (typeof item !== "string") {
        return false;
      }
      const len = utf8ByteLength(item);
      return len >= 1 && len <= MAX_WARNING_BYTES;
    })
  ) {
    return { ok: false, message: "The draft bundle warnings list is invalid." };
  }
  return { ok: true, bundle };
}

export function authoringProblemNode(answer) {
  if (answer.status === 0) {
    return h(
      "p",
      { class: "problem", role: "alert" },
      h("span", { "aria-hidden": "true" }, "⚠ "),
      "The authoring helper did not answer. It may be stopped, or the request timed out.",
    );
  }
  if (answer.status === 404 && answer.problem === null) {
    return h(
      "p",
      { class: "unavailable" },
      "The local authoring helper is not running on this host. Curated starter worlds and manual forms below remain available offline.",
    );
  }
  if (answer.problem === null) {
    return h(
      "p",
      { class: "problem", role: "alert" },
      h("span", { "aria-hidden": "true" }, "⚠ "),
      `The authoring helper returned an unreadable response (status ${answer.status}).`,
    );
  }
  const { code, detail } = answer.problem;
  const base = Object.hasOwn(AUTHORING_PROBLEMS, code)
    ? AUTHORING_PROBLEMS[code]
    : `The authoring helper refused this request (status ${answer.status}).`;
  return h(
    "p",
    { class: "problem", role: "alert" },
    h("span", { "aria-hidden": "true" }, "⚠ "),
    base,
    typeof detail === "string" && detail.trim() !== "" && h("span", { class: "hint" }, ` ${detail}`),
    h("span", { class: "hint" }, ` (code: ${code})`),
  );
}

function interventionPolicyText(policy) {
  return policy === 0
    ? "0 (simulated interventions disabled)"
    : "1 (simulated interventions only — inert proposals, no real-world actuation)";
}

function simpleTable(headers, bodyRows) {
  return h(
    "table",
    {},
    h("thead", {}, h("tr", {}, headers.map((label) => h("th", {}, label)))),
    h(
      "tbody",
      {},
      bodyRows.length === 0
        ? h("tr", {}, h("td", { colspan: String(headers.length) }, "None"))
        : bodyRows.map((cells) => h("tr", {}, cells.map((cell) => h("td", {}, String(cell))))),
    ),
  );
}

// Renders strictly the validated JSON AST fields of a DraftBundleV1 (never raw LLM prose).
export function renderDraftReview(bundle, { onApply, onApplyOptionOnly, onDiscard }) {
  const descriptor = bundle.scenario_room_draft.descriptor;
  const optionIndex = select(
    bundle.option_spec_drafts.map((spec, index) => [
      String(index),
      `OptionSpec draft ${index + 1} (${spec.options.length} options)`,
    ]),
  );
  const optionPreview = h("div", { class: "option-preview" });

  const renderOptions = () => {
    const chosen = bundle.option_spec_drafts[Number(optionIndex.value)] ?? bundle.option_spec_drafts[0];
    replace(
      optionPreview,
      simpleTable(
        ["Key", "Label", "Tags", "Lean hint", "Coordinates"],
        chosen.options.map((opt) => [
          opt.key,
          opt.label,
          opt.tags.join(", "),
          opt.lean_hint_micro === undefined ? "—" : fromMicro(opt.lean_hint_micro),
          opt.coordinates
            ? `${fromMicro(opt.coordinates.x_micro)}, ${fromMicro(opt.coordinates.z_micro)}`
            : "—",
        ]),
      ),
    );
  };
  optionIndex.addEventListener("change", renderOptions);
  renderOptions();

  const applyButton = h(
    "button",
    {
      type: "button",
      onclick: () => onApply(bundle, Number(optionIndex.value) || 0),
    },
    "Load draft into forms",
  );
  const applyOptionButton =
    bundle.option_spec_drafts.length > 1 &&
    onApplyOptionOnly &&
    h(
      "button",
      {
        type: "button",
        class: "quiet",
        onclick: () => onApplyOptionOnly(bundle, Number(optionIndex.value) || 0),
      },
      "Load selected OptionSpec only",
    );
  const discardButton = h(
    "button",
    {
      type: "button",
      class: "quiet",
      onclick: onDiscard,
    },
    "Discard draft",
  );

  return h(
    "section",
    { class: "review-panel", "aria-label": "Draft AST review" },
    h(
      "h4",
      {},
      h("span", { class: "badge", "data-provenance": bundle.source_kind }, bundle.source_kind),
      " Structured draft review",
    ),
    h(
      "p",
      { class: "hint" },
      "Generated strictly from the validated schema AST — raw model prose is never shown. Nothing has been saved to the Gateway yet. Recommended commit order: 1. Save Preference, 2. Save OptionSpec(s), 3. Save Scenario Room.",
    ),
    bundle.warnings.length > 0 && [
      h("p", { class: "warning" }, "Validator warnings:"),
      h(
        "ul",
        { class: "warnings" },
        bundle.warnings.map((warning) => h("li", {}, warning)),
      ),
    ],
    h("h5", {}, "Scenario Room parameters"),
    simpleTable(
      ["Field", "Value"],
      [
        ["Tick length (ms)", descriptor.tick_duration_ms],
        ["Number of Ticks", descriptor.max_ticks],
        ["Scheduler policy", descriptor.scheduler_policy],
        ["Intervention policy", interventionPolicyText(descriptor.intervention_policy)],
        ["Scheduler seed", descriptor.scheduler_seed],
        ["Governance ref", descriptor.governance_ref],
        ["Privacy export ref", descriptor.privacy_export_ref],
      ],
    ),
    h("h5", {}, "Plugins"),
    simpleTable(
      ["Plugin id", "Version"],
      descriptor.plugins.map((plugin) => [plugin.plugin_id, plugin.version]),
    ),
    h("h5", {}, "Rules"),
    simpleTable(
      ["Rule id", "Value"],
      descriptor.rules.map((rule) => [rule.rule_id, fromMicro(rule.value_micro)]),
    ),
    h("h5", {}, "Participants"),
    simpleTable(
      ["Entity id", "Kind"],
      descriptor.participants.map((participant) => [participant.entity_id, participant.kind]),
    ),
    h("h5", {}, "Initial conditions"),
    simpleTable(
      ["Entity id", "Dimension", "Value"],
      descriptor.initial_conditions.map((cond) => [cond.entity_id, cond.dimension, fromMicro(cond.value_micro)]),
    ),
    h("h5", {}, "Preference weights"),
    simpleTable(
      ["Dimension", "Weight"],
      bundle.preference_draft.weights.map((weight) => [weight.dimension, fromMicro(weight.weight_micro)]),
    ),
    h("h5", {}, "OptionSpecs"),
    bundle.option_spec_drafts.length > 1 && field("OptionSpec draft to load", optionIndex),
    optionPreview,
    h("div", { class: "review-actions" }, applyButton, applyOptionButton, discardButton),
  );
}

export function renderHostedDisclosure(disclosure, ackControl, gatewayNetwork) {
  return h(
    "div",
    { class: "disclosure", role: "region", "aria-label": "Hosted provider disclosure" },
    h("p", { class: "warning" }, "External hosted authoring provider active"),
    h(
      "p",
      {},
      "Submitting a draft sends your pasted text to this external completion vendor. Raw text is never persisted to Timelines.",
    ),
    gatewayNetwork === "denied" &&
      h(
        "p",
        { class: "hint" },
        "The Gateway itself remains network-denied; only the local authoring helper sends your draft prompt to the configured vendor.",
      ),
    simpleTable(
      ["Disclosure field", "Value"],
      [
        ["Vendor id", disclosure.vendor_id],
        ["Endpoint origin", disclosure.endpoint_origin],
        ["Model id", disclosure.model_id],
        ["Vendor terms digest", disclosure.vendor_terms_digest],
      ],
    ),
    check(
      "I acknowledge sending the authoring text below to this hosted provider for this session.",
      ackControl,
    ),
  );
}
