// Deterministic placeholder binding from a verified StarterWorldTemplateV1 and live
// Gateway v1 Session + AuthoringContext reads into a DraftBundleV1 object.

import { StarterWorldError } from "./cbor.js";
import { isCanonicalUlid, isDomainKey, STARTER_SOURCE_KIND } from "./templates.js";

const PLUGIN_VERSION_PREFIX = "$ADMITTED_PLUGIN_VERSION:";
const STRICT_SEMVER = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;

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

function resolvePlaceholder(raw, requiredPlugins, session, authoring, options) {
  if (!raw.includes("$")) {
    return raw;
  }
  if (raw === "$ACTOR_ENTITY_ID") {
    return selectSingleId(options.actorEntityId, session.principal.entity_ids, {
      invalid: "invalid-actor",
      missing: "missing-actor",
      ambiguous: "ambiguous-actor",
      label: "actor entity",
    });
  }
  if (raw === "$GOVERNANCE_REF") {
    if (!authoring.governance_record_id) {
      throw new StarterWorldError(
        "missing-governance-record",
        "AuthoringContext.governance_record_id is null",
      );
    }
    return authoring.governance_record_id;
  }
  if (raw === "$CONSENT_REF") {
    return resolveConsent(session.consents, options);
  }
  if (raw === "$WORLD_BODY_ID") {
    return selectSingleId(options.worldBodyId, authoring.world_bodies, {
      invalid: "missing-world-body",
      missing: "missing-world-body",
      ambiguous: "ambiguous-world-body",
      label: "world body",
    });
  }
  if (raw.startsWith(PLUGIN_VERSION_PREFIX)) {
    const pluginId = raw.slice(PLUGIN_VERSION_PREFIX.length);
    if (isDomainKey(pluginId)) {
      return resolvePluginVersion(pluginId, requiredPlugins, authoring.admitted_plugins);
    }
  }
  throw new StarterWorldError(
    "unknown-placeholder",
    `unrecognized placeholder token in template string: ${raw}`,
  );
}

function bindValue(value, requiredPlugins, session, authoring, options) {
  if (value === null || typeof value === "boolean" || typeof value === "number") {
    return value;
  }
  if (typeof value === "string") {
    return resolvePlaceholder(value, requiredPlugins, session, authoring, options);
  }
  if (Array.isArray(value)) {
    return value.map((item) => bindValue(item, requiredPlugins, session, authoring, options));
  }
  const out = {};
  for (const [key, val] of Object.entries(value)) {
    if (key.includes("$")) {
      throw new StarterWorldError(
        "unknown-placeholder",
        `placeholder token is not allowed in object key: ${key}`,
      );
    }
    out[key] = bindValue(val, requiredPlugins, session, authoring, options);
  }
  return out;
}

// Bind a verified starter-world template against live Session and AuthoringContext objects.
export function bindTemplate(template, session, authoring, options = {}) {
  if (!session || !session.principal || !Array.isArray(session.consents)) {
    throw new StarterWorldError("invalid-session-context", "Gateway Session is unavailable");
  }
  if (!authoring || !Array.isArray(authoring.admitted_plugins) || !Array.isArray(authoring.world_bodies)) {
    throw new StarterWorldError("invalid-authoring-context", "Gateway AuthoringContext is unavailable");
  }
  if (session.id !== session.principal.principal_id) {
    throw new StarterWorldError("invalid-session-context", "Session id does not match principal.principal_id");
  }
  if (session.id !== authoring.id) {
    throw new StarterWorldError("principal-mismatch", "Session Principal does not match AuthoringContext Principal");
  }

  const requiredPlugins = template.body.required_plugins;
  for (const pluginId of requiredPlugins) {
    resolvePluginVersion(pluginId, requiredPlugins, authoring.admitted_plugins);
  }

  const preferenceDraft = bindValue(template.body.preference_template, requiredPlugins, session, authoring, options);
  const optionSpecDrafts = template.body.option_spec_templates.map((entry) =>
    bindValue(entry, requiredPlugins, session, authoring, options),
  );
  const scenarioRoomDraft = bindValue(template.body.scenario_room_template, requiredPlugins, session, authoring, options);

  const descriptor = scenarioRoomDraft?.descriptor;
  if (!descriptor || typeof descriptor.intervention_policy !== "number" || (descriptor.intervention_policy & ~1) !== 0) {
    throw new StarterWorldError(
      "schema-validation-failed",
      "scenario_room_draft.descriptor.intervention_policy reserved bits 1..=7 must be 0",
    );
  }
  for (const plugin of descriptor.plugins ?? []) {
    if (!requiredPlugins.includes(plugin.plugin_id)) {
      throw new StarterWorldError(
        "undeclared-plugin-placeholder",
        `bound Plugin ${plugin.plugin_id} is not declared in body.required_plugins`,
      );
    }
  }
  if (options.requireExportPermitted) {
    const consentOk = session.consents.some(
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
