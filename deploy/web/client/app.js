// Stands in for the web client: signs in, creates one room and reads it back.
// The page address carries the two ids: #actor=<person id>&governance=<governance record id>
"use strict";

const given = new URLSearchParams(location.hash.slice(1));

async function call(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "x-piglor-actor-entity": given.get("actor"), ...options.headers },
  });
  if (!response.ok) {
    throw new Error(`${path} answered ${response.status}`);
  }
  return response.json();
}

async function run() {
  const session = await call("/v1/session");
  const consent = session.consents.find((each) => each.state === "granted");
  const descriptor = {
    schema_version: 1,
    tick_duration_ms: 100,
    max_ticks: 600,
    scheduler_seed: "04".repeat(32),
    scheduler_policy: 0,
    intervention_policy: 1,
    plugins: [{ plugin_id: "gateway-world-actions", version: "0.1.0" }],
    rules: [{ rule_id: "gateway-world-actions.nudge.scale", value_micro: 250000 }],
    participants: [{ entity_id: given.get("actor"), kind: "persona" }],
    initial_conditions: [],
    governance_ref: given.get("governance"),
    privacy_export_ref: consent.consent_ref,
  };
  const room = await call("/v1/scenario-rooms", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "Idempotency-Key": crypto.randomUUID(),
    },
    body: JSON.stringify({ descriptor }),
  });
  const read = await call(`/v1/scenario-rooms/${room.id}/revisions/1`);
  return `room read back: ${read.id === room.id}, mode: ${session.mode_profile.mode}`;
}

const result = document.getElementById("result");
run().then(
  (text) => {
    result.textContent = text;
  },
  (error) => {
    result.textContent = `failed: ${error.message}`;
  },
);
