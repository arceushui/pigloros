// Deterministic placeholder binding from a verified StarterWorldTemplateV1 and live
// Gateway v1 Session + AuthoringContext reads into a closed DraftBundleV1 object.

import { StarterWorldError } from "./cbor.js";
import { isCanonicalUlid, isDomainKey, STARTER_SOURCE_KIND } from "./templates.js";

const PLUGIN_VERSION_PREFIX = "$ADMITTED_PLUGIN_VERSION:";
const STRICT_SEMVER = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;

const PREFERENCE_KEYS = new Set(["schema_version", "weights", "parent"]);
const OPTION_SPEC_KEYS = new Set(["schema_version", "options", "parent"]);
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

export function parseStrictSemver(version) {
  if (typeof version !== "string") {
    return null;
  }
  const match = STRICT_SEMVER.exec(version);
  if (!match) {
    return null;
  }
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function compareSemver(left, right) {
  for (let i = 0; i < 3; i += 1) {
    if (left[i] !== right[i]) {
      return left[i] - right[i];
    }
  }
  return 0;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertClosedKeys(obj, allowed, required, label) {
  if (!isPlainObject(obj)) {
    throw new StarterWorldError("schema-validation-failed", `${label} must be a JSON object`);
  }
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new StarterWorldError("schema-validation-failed", `unexpected field ${label}.${key}`);
    }
  }
  for (const key of required) {
    if (!Object.hasOwn(obj, key)) {
      throw new StarterWorldError("schema-validation-failed", `missing required field ${label}.${key}`);
    }
  }
}

function selectSingleId(selected, available, codes) {
  const unique = [...new Set(available)].sort();
  if (selected !== undefined && selected !== null) {
    if (unique.includes(selected)) {
      return selected;
    }
    throw new StarterWorldError(codes.invalid, `selected ${codes.label} ${selected} is not available`);
  }
  if (unique.length === 1) {
    return unique[0];
  }
  if (unique.length === 0) {
    throw new StarterWorldError(codes.missing, `no ${codes.label} is available in Gateway context`);
  }
  throw new StarterWorldError(codes.ambiguous, `multiple ${codes.label} entries exist; select one explicitly`);
}

function resolveConsent(consents, options) {
  const matching = new Set();
  for (const entry of consents) {
    if (entry.state === "granted" && (!options.requireExportPermitted || entry.export_permitted)) {
      if (!isCanonicalUlid(entry.consent_ref)) {
        throw new StarterWorldError("invalid-session-context", `invalid consent_ref ULID: ${entry.consent_ref}`);
      }
      matching.add(entry.consent_ref);
    }
  }
  if (options.consentRef !== undefined && options.consentRef !== null) {
    if (matching.has(options.consentRef)) {
      return options.consentRef;
    }
    throw new StarterWorldError("missing-consent", `selected consent ${options.consentRef} is not an active matching grant`);
  }
  const sorted = [...matching].sort();
  if (sorted.length > 1 && options.strictSingleConsent) {
    throw new StarterWorldError("ambiguous-consent", "multiple active granted consents exist; select one explicitly");
  }
  if (sorted.length === 0) {
    throw new StarterWorldError("missing-consent", "no active granted consent matches in Session.consents");
  }
  return sorted[sorted.length - 1];
}

function resolvePluginVersion(pluginId, requiredPlugins, admittedPlugins) {
  if (!requiredPlugins.includes(pluginId)) {
    throw new StarterWorldError(
      "undeclared-plugin-placeholder",
      `Plugin ${pluginId} is not declared in body.required_plugins`,
    );
  }
  const candidates = [];
  for (const entry of admittedPlugins) {
    if (entry.plugin_id === pluginId) {
      const parsed = parseStrictSemver(entry.version);
      if (parsed !== null) {
        candidates.push([parsed, entry.version]);
      }
    }
  }
  candidates.sort(([left], [right]) => compareSemver(left, right));
  if (candidates.length === 0) {
    throw new StarterWorldError(
      "missing-required-plugin",
      `required Plugin ${pluginId} is not admitted in AuthoringContext`,
    );
  }
  return candidates[candidates.length - 1][1];
}

function resolvePlaceholder(raw, binder) {
  if (!raw.includes("$")) {
    return raw;
  }
  if (raw === "$ACTOR_ENTITY_ID") {
    return selectSingleId(binder.options.actorEntityId, binder.session.principal.entity_ids, {
      invalid: "invalid-actor",
      missing: "missing-actor",
      ambiguous: "ambiguous-actor",
      label: "actor entity",
    });
  }
  if (raw === "$GOVERNANCE_REF") {
    if (!binder.authoring.governance_record_id) {
      throw new StarterWorldError(
        "missing-governance-record",
        "AuthoringContext.governance_record_id is null",
      );
    }
    return binder.authoring.governance_record_id;
  }
  if (raw === "$CONSENT_REF") {
    return resolveConsent(binder.session.consents, binder.options);
  }
  if (raw === "$WORLD_BODY_ID") {
    return selectSingleId(binder.options.worldBodyId, binder.authoring.world_bodies, {
      invalid: "missing-world-body",
      missing: "missing-world-body",
      ambiguous: "ambiguous-world-body",
      label: "world body",
    });
  }
  if (raw.startsWith(PLUGIN_VERSION_PREFIX)) {
    const pluginId = raw.slice(PLUGIN_VERSION_PREFIX.length);
    if (isDomainKey(pluginId)) {
      return resolvePluginVersion(pluginId, binder.requiredPlugins, binder.authoring.admitted_plugins);
    }
  }
  throw new StarterWorldError(
    "unknown-placeholder",
    `unrecognized placeholder token in template string: ${raw}`,
  );
}

function bindValue(value, binder) {
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return value;
  }
  if (typeof value === "string") {
    return resolvePlaceholder(value, binder);
  }
  if (Array.isArray(value)) {
    return value.map((item) => bindValue(item, binder));
  }
  const out = Object.create(null);
  for (const [key, val] of Object.entries(value)) {
    if (key.includes("$")) {
      throw new StarterWorldError(
        "unknown-placeholder",
        `placeholder token is not allowed in object key: ${key}`,
      );
    }
    out[key] = bindValue(val, binder);
  }
  return out;
}

function validateContextInputs(session, authoring) {
  if (!isPlainObject(session) || !isPlainObject(session.principal) || !Array.isArray(session.consents)) {
    throw new StarterWorldError("invalid-session-context", "Gateway Session is unavailable");
  }
  if (!Array.isArray(session.principal.entity_ids) || !session.principal.entity_ids.every(isCanonicalUlid)) {
    throw new StarterWorldError("invalid-session-context", "Session.principal.entity_ids must contain canonical ULIDs");
  }
  if (!isCanonicalUlid(session.id) || !isCanonicalUlid(session.principal.principal_id)) {
    throw new StarterWorldError("invalid-session-context", "Session Principal IDs must be canonical ULIDs");
  }
  if (session.id !== session.principal.principal_id) {
    throw new StarterWorldError("invalid-session-context", "Session id does not match principal.principal_id");
  }
  if (!isPlainObject(authoring) || !Array.isArray(authoring.admitted_plugins) || !Array.isArray(authoring.world_bodies)) {
    throw new StarterWorldError("invalid-authoring-context", "Gateway AuthoringContext is unavailable");
  }
  if (!isCanonicalUlid(authoring.id)) {
    throw new StarterWorldError("invalid-authoring-context", "AuthoringContext.id must be a canonical ULID");
  }
  if (authoring.governance_record_id !== null && authoring.governance_record_id !== undefined && !isCanonicalUlid(authoring.governance_record_id)) {
    throw new StarterWorldError("invalid-authoring-context", "AuthoringContext.governance_record_id must be a canonical ULID or null");
  }
  if (!authoring.world_bodies.every(isCanonicalUlid)) {
    throw new StarterWorldError("invalid-authoring-context", "AuthoringContext.world_bodies must contain canonical ULIDs");
  }
  if (session.id !== authoring.id) {
    throw new StarterWorldError("principal-mismatch", "Session Principal does not match AuthoringContext Principal");
  }
}

function validateBoundDrafts(preferenceDraft, optionSpecDrafts, scenarioRoomDraft, binder) {
  assertClosedKeys(preferenceDraft, PREFERENCE_KEYS, ["schema_version", "weights"], "preference_draft");
  for (const optSpec of optionSpecDrafts) {
    assertClosedKeys(optSpec, OPTION_SPEC_KEYS, ["schema_version", "options"], "option_spec_draft");
  }
  assertClosedKeys(scenarioRoomDraft, ROOM_DRAFT_KEYS, ["descriptor"], "scenario_room_draft");
  const descriptor = scenarioRoomDraft.descriptor;
  assertClosedKeys(descriptor, DESCRIPTOR_KEYS, [...DESCRIPTOR_KEYS], "scenario_room_draft.descriptor");

  if (descriptor.intervention_policy !== 0 && descriptor.intervention_policy !== 1) {
    throw new StarterWorldError(
      "schema-validation-failed",
      "scenario_room_draft.descriptor.intervention_policy reserved bits 1..=7 must be 0",
    );
  }
  if (!Array.isArray(descriptor.plugins) || descriptor.plugins.length === 0) {
    throw new StarterWorldError("schema-validation-failed", "scenario_room_draft.descriptor.plugins must be a non-empty array");
  }
  const admittedSet = new Set(
    binder.authoring.admitted_plugins
      .filter((entry) => parseStrictSemver(entry.version) !== null)
      .map((entry) => `${entry.plugin_id}@${entry.version}`),
  );
  for (const plugin of descriptor.plugins) {
    if (!isPlainObject(plugin) || typeof plugin.plugin_id !== "string" || typeof plugin.version !== "string") {
      throw new StarterWorldError("schema-validation-failed", "descriptor Plugin entry must be a {plugin_id, version} object");
    }
    if (!binder.requiredPlugins.includes(plugin.plugin_id)) {
      throw new StarterWorldError(
        "undeclared-plugin-placeholder",
        `bound Plugin ${plugin.plugin_id} is not declared in body.required_plugins`,
      );
    }
    if (!admittedSet.has(`${plugin.plugin_id}@${plugin.version}`)) {
      throw new StarterWorldError(
        "schema-validation-failed",
        `Plugin ${plugin.plugin_id} ${plugin.version} is not admitted by AuthoringContext`,
      );
    }
  }
  if (binder.options.requireExportPermitted) {
    const consentOk = binder.session.consents.some(
      (entry) =>
        entry.state === "granted" &&
        entry.export_permitted &&
        entry.consent_ref === descriptor.privacy_export_ref,
    );
    if (!consentOk) {
      throw new StarterWorldError(
        "missing-consent",
        "bound privacy_export_ref does not grant export_permitted",
      );
    }
  }
}

// Bind a verified starter-world template against live Session and AuthoringContext objects.
export function bindTemplate(template, session, authoring, options = {}) {
  validateContextInputs(session, authoring);
  const binder = {
    requiredPlugins: template.body.required_plugins,
    session,
    authoring,
    options,
  };
  for (const pluginId of binder.requiredPlugins) {
    resolvePluginVersion(pluginId, binder.requiredPlugins, authoring.admitted_plugins);
  }
  const preferenceDraft = bindValue(template.body.preference_template, binder);
  const optionSpecDrafts = template.body.option_spec_templates.map((entry) =>
    bindValue(entry, binder),
  );
  const scenarioRoomDraft = bindValue(template.body.scenario_room_template, binder);
  validateBoundDrafts(preferenceDraft, optionSpecDrafts, scenarioRoomDraft, binder);

  return {
    schema_version: 1,
    source_kind: STARTER_SOURCE_KIND,
    template_digest: template.header.template_digest,
    preference_draft: preferenceDraft,
    option_spec_drafts: optionSpecDrafts,
    scenario_room_draft: scenarioRoomDraft,
    warnings: [],
  };
}
