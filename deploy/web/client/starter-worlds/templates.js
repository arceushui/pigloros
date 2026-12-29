// Curated offline starter-world gallery and closed StarterWorldTemplateV1 verification.

import {
  astToPlain,
  compareByteArrays,
  parseStrictJson,
  StarterWorldError,
  templateBodyDigest,
} from "./cbor.js";

export const MAX_TEMPLATE_BYTES = 131072;
export const TEMPLATE_SCHEMA_VERSION = 1;
export const STARTER_SOURCE_KIND = "starter-template";
export const MAX_REQUIRED_PLUGINS = 32;
export const MAX_OPTION_SPEC_TEMPLATES = 8;

const UTF8 = new TextEncoder();
const DOMAIN_KEY = /^[a-z][a-z0-9_.-]{0,127}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const TEMPLATE_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const CANONICAL_ULID = /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/;

export const isDomainKey = (value) => typeof value === "string" && DOMAIN_KEY.test(value);
export const isHex64 = (value) => typeof value === "string" && HEX64.test(value);
export const isTemplateId = (value) => typeof value === "string" && TEMPLATE_ID.test(value);
export const isCanonicalUlid = (value) => typeof value === "string" && CANONICAL_ULID.test(value);

function expectExactObject(value, expectedKeys, context) {
  if (!(value instanceof Map)) {
    throw new StarterWorldError("invalid-template", `${context} must be a JSON object`);
  }
  if (value.size !== expectedKeys.length || !expectedKeys.every((key) => value.has(key))) {
    throw new StarterWorldError(
      "invalid-template",
      `${context} must contain exactly the required closed fields`,
    );
  }
  return value;
}

function expectString(map, key, context) {
  const value = map.get(key);
  if (typeof value !== "string") {
    throw new StarterWorldError("invalid-template", `${context}.${key} must be a string`);
  }
  return value;
}

function compareUtf8Bytes(left, right) {
  return compareByteArrays(UTF8.encode(left), UTF8.encode(right));
}

function parseRequiredPlugins(value) {
  if (!Array.isArray(value)) {
    throw new StarterWorldError("invalid-template", "body.required_plugins must be an array");
  }
  if (value.length === 0 || value.length > MAX_REQUIRED_PLUGINS) {
    throw new StarterWorldError(
      "invalid-template",
      "body.required_plugins must contain between 1 and 32 Plugin identifiers",
    );
  }
  const plugins = [];
  for (const item of value) {
    if (typeof item !== "string") {
      throw new StarterWorldError("invalid-template", "body.required_plugins entries must be strings");
    }
    if (!isDomainKey(item)) {
      throw new StarterWorldError(
        "invalid-template",
        `body.required_plugins contains invalid domain key ${item}`,
      );
    }
    if (plugins.length > 0 && compareUtf8Bytes(plugins[plugins.length - 1], item) >= 0) {
      throw new StarterWorldError(
        "invalid-template",
        "body.required_plugins must be unique and sorted strictly ascending by UTF-8 bytes",
      );
    }
    plugins.push(item);
  }
  return plugins;
}

function parseOptionSpecTemplates(value) {
  if (!Array.isArray(value)) {
    throw new StarterWorldError("invalid-template", "body.option_spec_templates must be an array");
  }
  if (value.length === 0 || value.length > MAX_OPTION_SPEC_TEMPLATES) {
    throw new StarterWorldError(
      "invalid-template",
      "body.option_spec_templates must contain between 1 and 8 objects",
    );
  }
  const out = [];
  for (const item of value) {
    if (!(item instanceof Map)) {
      throw new StarterWorldError(
        "invalid-template",
        "body.option_spec_templates entries must be JSON objects",
      );
    }
    out.push(astToPlain(item));
  }
  return out;
}

function expectObjectPlain(value, context) {
  if (!(value instanceof Map)) {
    throw new StarterWorldError("invalid-template", `${context} must be a JSON object`);
  }
  return astToPlain(value);
}

function parseHeader(value, computedDigest) {
  const header = expectExactObject(
    value,
    ["schema_version", "template_id", "source_kind", "template_digest"],
    "header",
  );
  if (header.get("schema_version") !== TEMPLATE_SCHEMA_VERSION) {
    throw new StarterWorldError("unsupported-template-version", "header.schema_version must be 1");
  }
  const templateId = expectString(header, "template_id", "header");
  if (!isTemplateId(templateId)) {
    throw new StarterWorldError(
      "invalid-template",
      "header.template_id must match ^[a-z0-9][a-z0-9-]{0,63}$",
    );
  }
  const sourceKind = expectString(header, "source_kind", "header");
  if (sourceKind !== STARTER_SOURCE_KIND) {
    throw new StarterWorldError("invalid-template", "header.source_kind must be starter-template");
  }
  const declaredDigest = expectString(header, "template_digest", "header");
  if (!isHex64(declaredDigest)) {
    throw new StarterWorldError(
      "invalid-template",
      "header.template_digest must be a 64-character lowercase hex digest",
    );
  }
  if (declaredDigest !== computedDigest) {
    throw new StarterWorldError(
      "template-digest-mismatch",
      `declared digest ${declaredDigest} does not match computed ${computedDigest}`,
    );
  }
  return {
    template_id: templateId,
    source_kind: sourceKind,
    template_digest: declaredDigest,
  };
}

// Parse, validate, and digest-verify raw StarterWorldTemplateV1 JSON text.
export function parseAndVerifyTemplate(rawText) {
  if (typeof rawText !== "string") {
    throw new StarterWorldError("invalid-json", "template input must be a string");
  }
  const byteLen = UTF8.encode(rawText).length;
  if (byteLen > MAX_TEMPLATE_BYTES) {
    throw new StarterWorldError(
      "template-too-large",
      `template size ${byteLen} exceeds maximum ${MAX_TEMPLATE_BYTES} bytes`,
    );
  }
  const rootValue = parseStrictJson(rawText);
  const root = expectExactObject(rootValue, ["header", "body"], "template");
  const headerValue = root.get("header");
  if (headerValue instanceof Map && headerValue.get("schema_version") !== TEMPLATE_SCHEMA_VERSION) {
    throw new StarterWorldError("unsupported-template-version", "header.schema_version must be 1");
  }
  const bodyValue = root.get("body");
  const bodyMap = expectExactObject(
    bodyValue,
    ["required_plugins", "preference_template", "option_spec_templates", "scenario_room_template"],
    "body",
  );
  const requiredPlugins = parseRequiredPlugins(bodyMap.get("required_plugins"));
  const preferenceTemplate = expectObjectPlain(
    bodyMap.get("preference_template"),
    "body.preference_template",
  );
  const optionSpecTemplates = parseOptionSpecTemplates(bodyMap.get("option_spec_templates"));
  const scenarioRoomTemplate = expectObjectPlain(
    bodyMap.get("scenario_room_template"),
    "body.scenario_room_template",
  );
  const computedDigest = templateBodyDigest(bodyValue);
  const header = parseHeader(headerValue, computedDigest);
  return {
    header,
    body: {
      required_plugins: requiredPlugins,
      preference_template: preferenceTemplate,
      option_spec_templates: optionSpecTemplates,
      scenario_room_template: scenarioRoomTemplate,
    },
  };
}

export const BUNDLED_TEMPLATES = [
  {
    template_id: "housing-zoning-reform",
    title: "Local Housing and Transit Zoning Reform",
    summary: "Compare mixed-use transit infill, inclusionary overlays, and single-family caps across coupled civic trust, opinion, and housing economy areas.",
    rawJson: "{\n  \"header\": {\n    \"schema_version\": 1,\n    \"template_id\": \"housing-zoning-reform\",\n    \"source_kind\": \"starter-template\",\n    \"template_digest\": \"f6a2881281d0862b6bedd9e0129a6c26acbeb6dc012d76a1fb88ff8106fef365\"\n  },\n  \"body\": {\n    \"required_plugins\": [\n      \"gateway-world-actions\",\n      \"society-area-a\",\n      \"society-area-b\",\n      \"society-area-c\"\n    ],\n    \"preference_template\": {\n      \"schema_version\": 1,\n      \"weights\": [\n        {\n          \"dimension\": \"housing_affordability\",\n          \"weight_micro\": 850000\n        },\n        {\n          \"dimension\": \"neighborhood_cohesion\",\n          \"weight_micro\": 650000\n        },\n        {\n          \"dimension\": \"transit_access\",\n          \"weight_micro\": 550000\n        },\n        {\n          \"dimension\": \"displacement_risk\",\n          \"weight_micro\": -700000\n        }\n      ]\n    },\n    \"option_spec_templates\": [\n      {\n        \"schema_version\": 1,\n        \"options\": [\n          {\n            \"key\": \"infill-corridor\",\n            \"label\": \"Mixed-use transit corridor infill\",\n            \"tags\": [\n              \"housing_affordability\",\n              \"transit_access\"\n            ],\n            \"lean_hint_micro\": 200000,\n            \"coordinates\": {\n              \"x_micro\": 1200000,\n              \"z_micro\": 400000\n            }\n          },\n          {\n            \"key\": \"inclusionary-overlay\",\n            \"label\": \"Inclusionary housing overlay with tenant support\",\n            \"tags\": [\n              \"housing_affordability\",\n              \"neighborhood_cohesion\",\n              \"transit_access\"\n            ],\n            \"lean_hint_micro\": 100000,\n            \"coordinates\": {\n              \"x_micro\": 500000,\n              \"z_micro\": -600000\n            }\n          },\n          {\n            \"key\": \"status-quo-zoning\",\n            \"label\": \"Keep existing single-family zoning cap\",\n            \"tags\": [\n              \"neighborhood_cohesion\",\n              \"displacement_risk\"\n            ],\n            \"coordinates\": {\n              \"x_micro\": -800000,\n              \"z_micro\": 200000\n            }\n          }\n        ]\n      }\n    ],\n    \"scenario_room_template\": {\n      \"descriptor\": {\n        \"schema_version\": 1,\n        \"tick_duration_ms\": 100,\n        \"max_ticks\": 600,\n        \"scheduler_seed\": \"1111111111111111111111111111111111111111111111111111111111111111\",\n        \"scheduler_policy\": 0,\n        \"intervention_policy\": 1,\n        \"plugins\": [\n          {\n            \"plugin_id\": \"gateway-world-actions\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:gateway-world-actions\"\n          },\n          {\n            \"plugin_id\": \"society-area-a\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-a\"\n          },\n          {\n            \"plugin_id\": \"society-area-b\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-b\"\n          },\n          {\n            \"plugin_id\": \"society-area-c\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-c\"\n          }\n        ],\n        \"rules\": [\n          {\n            \"rule_id\": \"gateway-world-actions.nudge.scale\",\n            \"value_micro\": 250000\n          },\n          {\n            \"rule_id\": \"society-area-a.housing.supply_shift\",\n            \"value_micro\": 400000\n          },\n          {\n            \"rule_id\": \"society-area-b.opinion.civic_sensitivity\",\n            \"value_micro\": 500000\n          },\n          {\n            \"rule_id\": \"society-area-c.economy.rent_elasticity\",\n            \"value_micro\": -350000\n          }\n        ],\n        \"participants\": [\n          {\n            \"entity_id\": \"$ACTOR_ENTITY_ID\",\n            \"kind\": \"persona\"\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DH0VS00001\",\n            \"kind\": \"society\"\n          }\n        ],\n        \"initial_conditions\": [\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DH0VS00001\",\n            \"dimension\": \"trust\",\n            \"value_micro\": 620000\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DH0VS00001\",\n            \"dimension\": \"opinion\",\n            \"value_micro\": 540000\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DH0VS00001\",\n            \"dimension\": \"economy\",\n            \"value_micro\": 480000\n          }\n        ],\n        \"governance_ref\": \"$GOVERNANCE_REF\",\n        \"privacy_export_ref\": \"$CONSENT_REF\"\n      }\n    }\n  }\n}\n",
  },
  {
    template_id: "town-resource-price-shock",
    title: "Town Energy and Resource Price Shock",
    summary: "Compare municipal reserve release, targeted rebates, and full price pass-through during a multi-tick supply shock.",
    rawJson: "{\n  \"header\": {\n    \"schema_version\": 1,\n    \"template_id\": \"town-resource-price-shock\",\n    \"source_kind\": \"starter-template\",\n    \"template_digest\": \"3297b5685ac1f6e19e5c5f7f8e5e7fc3d5ac26c78bb3aea16e1d968572afd91a\"\n  },\n  \"body\": {\n    \"required_plugins\": [\n      \"gateway-world-actions\",\n      \"society-area-a\",\n      \"society-area-b\",\n      \"society-area-c\"\n    ],\n    \"preference_template\": {\n      \"schema_version\": 1,\n      \"weights\": [\n        {\n          \"dimension\": \"household_stability\",\n          \"weight_micro\": 900000\n        },\n        {\n          \"dimension\": \"local_supply\",\n          \"weight_micro\": 600000\n        },\n        {\n          \"dimension\": \"fiscal_balance\",\n          \"weight_micro\": 450000\n        },\n        {\n          \"dimension\": \"price_volatility\",\n          \"weight_micro\": -800000\n        }\n      ]\n    },\n    \"option_spec_templates\": [\n      {\n        \"schema_version\": 1,\n        \"options\": [\n          {\n            \"key\": \"strategic-reserve\",\n            \"label\": \"Release municipal energy reserve\",\n            \"tags\": [\n              \"household_stability\",\n              \"local_supply\"\n            ],\n            \"lean_hint_micro\": 150000,\n            \"coordinates\": {\n              \"x_micro\": 900000,\n              \"z_micro\": -300000\n            }\n          },\n          {\n            \"key\": \"targeted-rebate\",\n            \"label\": \"Targeted low-income utility rebate\",\n            \"tags\": [\n              \"household_stability\",\n              \"fiscal_balance\"\n            ],\n            \"lean_hint_micro\": 100000,\n            \"coordinates\": {\n              \"x_micro\": 200000,\n              \"z_micro\": 700000\n            }\n          },\n          {\n            \"key\": \"market-pass-through\",\n            \"label\": \"Allow full market price pass-through\",\n            \"tags\": [\n              \"fiscal_balance\",\n              \"price_volatility\"\n            ],\n            \"coordinates\": {\n              \"x_micro\": -1100000,\n              \"z_micro\": -500000\n            }\n          }\n        ]\n      }\n    ],\n    \"scenario_room_template\": {\n      \"descriptor\": {\n        \"schema_version\": 1,\n        \"tick_duration_ms\": 200,\n        \"max_ticks\": 480,\n        \"scheduler_seed\": \"2222222222222222222222222222222222222222222222222222222222222222\",\n        \"scheduler_policy\": 0,\n        \"intervention_policy\": 1,\n        \"plugins\": [\n          {\n            \"plugin_id\": \"gateway-world-actions\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:gateway-world-actions\"\n          },\n          {\n            \"plugin_id\": \"society-area-a\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-a\"\n          },\n          {\n            \"plugin_id\": \"society-area-b\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-b\"\n          },\n          {\n            \"plugin_id\": \"society-area-c\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-c\"\n          }\n        ],\n        \"rules\": [\n          {\n            \"rule_id\": \"gateway-world-actions.nudge.scale\",\n            \"value_micro\": 300000\n          },\n          {\n            \"rule_id\": \"society-area-a.trust.relief_credibility\",\n            \"value_micro\": 350000\n          },\n          {\n            \"rule_id\": \"society-area-b.opinion.scarcity_salience\",\n            \"value_micro\": -450000\n          },\n          {\n            \"rule_id\": \"society-area-c.economy.price_shock\",\n            \"value_micro\": -600000\n          }\n        ],\n        \"participants\": [\n          {\n            \"entity_id\": \"$ACTOR_ENTITY_ID\",\n            \"kind\": \"persona\"\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DRES000002\",\n            \"kind\": \"society\"\n          }\n        ],\n        \"initial_conditions\": [\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DRES000002\",\n            \"dimension\": \"trust\",\n            \"value_micro\": 550000\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DRES000002\",\n            \"dimension\": \"opinion\",\n            \"value_micro\": 460000\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DRES000002\",\n            \"dimension\": \"economy\",\n            \"value_micro\": 390000\n          }\n        ],\n        \"governance_ref\": \"$GOVERNANCE_REF\",\n        \"privacy_export_ref\": \"$CONSENT_REF\"\n      }\n    }\n  }\n}\n",
  },
  {
    template_id: "civic-trust-misinformation",
    title: "Civic Trust and Misinformation Cascade",
    summary: "Compare verifiable open audit briefs, facilitated neighborhood forums, and passive waiting under a rumor cascade.",
    rawJson: "{\n  \"header\": {\n    \"schema_version\": 1,\n    \"template_id\": \"civic-trust-misinformation\",\n    \"source_kind\": \"starter-template\",\n    \"template_digest\": \"453320a565beb880a59367b98b93cb478d80a1fd09d7e7af4be4eb1ca31bd5c3\"\n  },\n  \"body\": {\n    \"required_plugins\": [\n      \"gateway-world-actions\",\n      \"society-area-a\",\n      \"society-area-b\",\n      \"society-area-c\"\n    ],\n    \"preference_template\": {\n      \"schema_version\": 1,\n      \"weights\": [\n        {\n          \"dimension\": \"civic_trust\",\n          \"weight_micro\": 920000\n        },\n        {\n          \"dimension\": \"transparency\",\n          \"weight_micro\": 780000\n        },\n        {\n          \"dimension\": \"community_cohesion\",\n          \"weight_micro\": 620000\n        },\n        {\n          \"dimension\": \"rumor_amplification\",\n          \"weight_micro\": -850000\n        }\n      ]\n    },\n    \"option_spec_templates\": [\n      {\n        \"schema_version\": 1,\n        \"options\": [\n          {\n            \"key\": \"open-audit-brief\",\n            \"label\": \"Publish verifiable open audit brief\",\n            \"tags\": [\n              \"civic_trust\",\n              \"transparency\"\n            ],\n            \"lean_hint_micro\": 250000,\n            \"coordinates\": {\n              \"x_micro\": 1400000,\n              \"z_micro\": 100000\n            }\n          },\n          {\n            \"key\": \"neighborhood-forum\",\n            \"label\": \"Host facilitated neighborhood forums\",\n            \"tags\": [\n              \"civic_trust\",\n              \"community_cohesion\",\n              \"transparency\"\n            ],\n            \"lean_hint_micro\": 150000,\n            \"coordinates\": {\n              \"x_micro\": 600000,\n              \"z_micro\": 900000\n            }\n          },\n          {\n            \"key\": \"silent-wait\",\n            \"label\": \"Wait for rumors to fade organically\",\n            \"tags\": [\n              \"rumor_amplification\"\n            ],\n            \"coordinates\": {\n              \"x_micro\": -1200000,\n              \"z_micro\": -900000\n            }\n          }\n        ]\n      }\n    ],\n    \"scenario_room_template\": {\n      \"descriptor\": {\n        \"schema_version\": 1,\n        \"tick_duration_ms\": 150,\n        \"max_ticks\": 360,\n        \"scheduler_seed\": \"3333333333333333333333333333333333333333333333333333333333333333\",\n        \"scheduler_policy\": 0,\n        \"intervention_policy\": 1,\n        \"plugins\": [\n          {\n            \"plugin_id\": \"gateway-world-actions\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:gateway-world-actions\"\n          },\n          {\n            \"plugin_id\": \"society-area-a\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-a\"\n          },\n          {\n            \"plugin_id\": \"society-area-b\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-b\"\n          },\n          {\n            \"plugin_id\": \"society-area-c\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-c\"\n          }\n        ],\n        \"rules\": [\n          {\n            \"rule_id\": \"gateway-world-actions.nudge.scale\",\n            \"value_micro\": 200000\n          },\n          {\n            \"rule_id\": \"society-area-a.trust.verification_gain\",\n            \"value_micro\": 550000\n          },\n          {\n            \"rule_id\": \"society-area-b.opinion.rumor_decay\",\n            \"value_micro\": -300000\n          },\n          {\n            \"rule_id\": \"society-area-c.economy.civic_participation\",\n            \"value_micro\": 250000\n          }\n        ],\n        \"participants\": [\n          {\n            \"entity_id\": \"$ACTOR_ENTITY_ID\",\n            \"kind\": \"persona\"\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DC1V1C0003\",\n            \"kind\": \"society\"\n          }\n        ],\n        \"initial_conditions\": [\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DC1V1C0003\",\n            \"dimension\": \"trust\",\n            \"value_micro\": 420000\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DC1V1C0003\",\n            \"dimension\": \"opinion\",\n            \"value_micro\": 380000\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DC1V1C0003\",\n            \"dimension\": \"economy\",\n            \"value_micro\": 610000\n          }\n        ],\n        \"governance_ref\": \"$GOVERNANCE_REF\",\n        \"privacy_export_ref\": \"$CONSENT_REF\"\n      }\n    }\n  }\n}\n",
  },
  {
    template_id: "community-rule-change",
    title: "Community Commons Rule Change",
    summary: "Compare cooperative access quotas, tiered fees, and rotating stewardship for a shared community resource.",
    rawJson: "{\n  \"header\": {\n    \"schema_version\": 1,\n    \"template_id\": \"community-rule-change\",\n    \"source_kind\": \"starter-template\",\n    \"template_digest\": \"92b75fa39793683ecee987dc2dc76063ef52592fe7ac10222c183cc60ab08366\"\n  },\n  \"body\": {\n    \"required_plugins\": [\n      \"gateway-world-actions\",\n      \"society-area-a\",\n      \"society-area-b\",\n      \"society-area-c\"\n    ],\n    \"preference_template\": {\n      \"schema_version\": 1,\n      \"weights\": [\n        {\n          \"dimension\": \"fairness\",\n          \"weight_micro\": 880000\n        },\n        {\n          \"dimension\": \"participation\",\n          \"weight_micro\": 720000\n        },\n        {\n          \"dimension\": \"predictability\",\n          \"weight_micro\": 540000\n        },\n        {\n          \"dimension\": \"compliance_friction\",\n          \"weight_micro\": -500000\n        }\n      ]\n    },\n    \"option_spec_templates\": [\n      {\n        \"schema_version\": 1,\n        \"options\": [\n          {\n            \"key\": \"cooperative-quota\",\n            \"label\": \"Shared cooperative access quota\",\n            \"tags\": [\n              \"fairness\",\n              \"participation\"\n            ],\n            \"lean_hint_micro\": 180000,\n            \"coordinates\": {\n              \"x_micro\": 800000,\n              \"z_micro\": 600000\n            }\n          },\n          {\n            \"key\": \"rotating-stewardship\",\n            \"label\": \"Rotating member stewardship schedule\",\n            \"tags\": [\n              \"fairness\",\n              \"participation\",\n              \"predictability\"\n            ],\n            \"lean_hint_micro\": 120000,\n            \"coordinates\": {\n              \"x_micro\": 1000000,\n              \"z_micro\": -400000\n            }\n          },\n          {\n            \"key\": \"tiered-access-fee\",\n            \"label\": \"Tiered peak-hour access fee\",\n            \"tags\": [\n              \"predictability\",\n              \"compliance_friction\"\n            ],\n            \"coordinates\": {\n              \"x_micro\": -400000,\n              \"z_micro\": 800000\n            }\n          }\n        ]\n      }\n    ],\n    \"scenario_room_template\": {\n      \"descriptor\": {\n        \"schema_version\": 1,\n        \"tick_duration_ms\": 250,\n        \"max_ticks\": 300,\n        \"scheduler_seed\": \"4444444444444444444444444444444444444444444444444444444444444444\",\n        \"scheduler_policy\": 0,\n        \"intervention_policy\": 1,\n        \"plugins\": [\n          {\n            \"plugin_id\": \"gateway-world-actions\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:gateway-world-actions\"\n          },\n          {\n            \"plugin_id\": \"society-area-a\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-a\"\n          },\n          {\n            \"plugin_id\": \"society-area-b\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-b\"\n          },\n          {\n            \"plugin_id\": \"society-area-c\",\n            \"version\": \"$ADMITTED_PLUGIN_VERSION:society-area-c\"\n          }\n        ],\n        \"rules\": [\n          {\n            \"rule_id\": \"gateway-world-actions.nudge.scale\",\n            \"value_micro\": 250000\n          },\n          {\n            \"rule_id\": \"society-area-a.trust.stewardship_norm\",\n            \"value_micro\": 450000\n          },\n          {\n            \"rule_id\": \"society-area-b.opinion.rule_legitimacy\",\n            \"value_micro\": 400000\n          },\n          {\n            \"rule_id\": \"society-area-c.economy.commons_yield\",\n            \"value_micro\": 500000\n          }\n        ],\n        \"participants\": [\n          {\n            \"entity_id\": \"$ACTOR_ENTITY_ID\",\n            \"kind\": \"persona\"\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DC0MM00004\",\n            \"kind\": \"society\"\n          }\n        ],\n        \"initial_conditions\": [\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DC0MM00004\",\n            \"dimension\": \"trust\",\n            \"value_micro\": 680000\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DC0MM00004\",\n            \"dimension\": \"opinion\",\n            \"value_micro\": 640000\n          },\n          {\n            \"entity_id\": \"01JC0STARTERW0R1DC0MM00004\",\n            \"dimension\": \"economy\",\n            \"value_micro\": 710000\n          }\n        ],\n        \"governance_ref\": \"$GOVERNANCE_REF\",\n        \"privacy_export_ref\": \"$CONSENT_REF\"\n      }\n    }\n  }\n}\n",
  },
];

// Return every bundled starter world, digest-verified offline.
export function listGallery() {
  return BUNDLED_TEMPLATES.map((spec) => {
    const template = parseAndVerifyTemplate(spec.rawJson);
    return {
      template_id: template.header.template_id,
      title: spec.title,
      summary: spec.summary,
      source_kind: template.header.source_kind,
      template_digest: template.header.template_digest,
      required_plugins: template.body.required_plugins,
      rawJson: spec.rawJson,
    };
  });
}
