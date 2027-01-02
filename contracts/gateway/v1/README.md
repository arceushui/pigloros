# Gateway v1 contract

The language-neutral contract for the PiglorOS Gateway. Clients use these files without depending
on the Rust source, private crates, or database.

| File | What it is |
|------|------------|
| [`openapi.json`](openapi.json) | The canonical description: OpenAPI 3.1.1 with the JSON Schema 2020-12 dialect. |
| [`problem-types.json`](problem-types.json) | The open RFC 9457 problem-type registry: every failure `code`, its `type` URN, `title` and permitted HTTP statuses. A later v1 revision may add a problem type (rule 5). |
| [`execution-mode-profiles.json`](execution-mode-profiles.json) | The GMD1 declaration of the two Gateway execution-mode profiles, from which a client recomputes every `mode_profile_digest`. Its closed schema is [`execution-mode-profiles.schema.json`](execution-mode-profiles.schema.json). |
| [`examples/`](examples/) | Golden request and response pairs, positive and fail-closed, for every operation. |
| [`compatibility/examples/`](compatibility/examples/) | The frozen golden examples that stay valid for the whole compatibility window. |

`scripts/check_gateway_contract.py` checks all of them in CI, together with the served responses
recorded by the gateway-client-conformance fixtures. Those fixtures are also executed against the
served routers by `apps/pos-gateway-conformance-adapter`, so a served response they cover cannot
drift from the description. The golden examples are validated against the description only; the
Gateway's own router tests cover the unknown-member and API-major negotiation behavior they show.
The frozen compatibility snapshot is a CI fixture. The files above define the
client-facing contract.

## Operations

Every operation has an `operationId` and an `x-pigloros-status`:

- `served`: the Gateway serves it today and its responses are drift-checked. `x-pigloros-listeners`
  names the listeners that serve it: `loopback` (the complete local API) or also `public` (the
  spectator-only Prediction Ledger routes of a non-loopback bind).
- `draft`: the operation is specified but is not registered by the current Gateway router. Its
  golden examples validate the contract shape; they do not claim that the implementation serves
  the operation. A draft operation can change until the implementation serves it.

## Schemas and media types

- Every component schema has a stable `$id` of the form `urn:pigloros:gateway:v1:schema:<name>`.
  Draft schemas carry `x-pigloros-maturity: draft`. `Session` and every Fork, ensemble and Replay
  resource read compose the resource envelope (schema ID, resource ID, revision or generation, provenance,
  `mode_profile`, `execution_profile` and capability-filtered availability, whose withheld
  reasons are `unknown`, `unauthorized`, `revoked`, `deleted` and `unavailable`). The envelope and
  the schemas it reaches are frozen with `GET /v1/session`, so each of them composes the
  frozen envelope.
- `GET /v1/session` is served: the acting Principal's own Session, derived by the host
  from its recorded grant, the bound execution mode and the authority evaluator, never from the
  request. It requires the `session.read` grant like any protected operation.
- `GET /v1/authoring-context` is served: read-only host discovery context for the acting
  Principal under `session.read`, exposing `governance_record_id`, bundled `admitted_plugins`
  sorted by `(plugin_id UTF-8 bytes, numeric SemVer core tuple)`, recorded `world_bodies`
  sorted by canonical uppercase ULID text, and the store's monotonic `redaction_generation`;
  `generation` is monotonic over Session generation, `redaction_generation`, the host
  `world-bodies` Logical Head, and the host `admitted_plugins` catalogue generation.
  Its `provenance.digest` is BLAKE3(UTF-8 `PiglorOS.GatewayAuthoringContext.v1` || 0x00 ||
  canonical RFC 8949 §4.2 CBOR of the 8-element array `[id, generation, redaction_generation,
  mode_profile.mode_profile_digest, mode_profile.binding_epoch, governance_record_id,
  admitted_plugins_rows, world_bodies]`), and its origin is `host-derived`.
- The server currently returns `contract.contract_version: 1.0.0-draft`; the schema also accepts
  `1.0.0`.
- `POST /v1/me/consent-revocations` is served: the acting Principal revokes one of the
  consents its `Session` lists, named by `consent_ref`, under the `consent.revoke` grant. The
  revocation is a `consent.revoked.v1` Event on the Principal's consent Timeline; its sequence
  is the revocation fence and it takes effect before the next decision. From then on every operation
  the consent governs (the granted operations of its purpose and data categories) is
  `403 revoked`; every other operation stays available, and no consent ever governs reading the
  Session, revoking a consent or the network capability. A consent the acting entity is not a
  party to (its subject or grantee) is `404 not-found-or-unavailable`, and the Session lists only
  the consents the acting entity is a party to. Revocation stops future protected work and deletes nothing;
  erasure is a separate operation (see [Erasure](#erasure)).
- Open identifiers and server invariants. Frozen with Session, `ExecutionProfileId`,
  `GatewayModeProfileId`, `mode`, `execution_profile.reason` and `network_grants` are bounded,
  pattern-checked strings rather than enumerations, so a later v1 revision can add a profile,
  mode, reason or operator grant. What the Gateway emits today is a server invariant stated in
  each schema: the profile families of rule 3, the two modes `local` and `air-gapped` of
  `gateway-mode-local-v1` and `gateway-mode-air-gapped-v1`, the reason `not-installed`, and the
  operator grants `owntracks` and `public-read-only` (none in Air-Gapped mode). A client handles
  a value it does not know as unknown and never fails on it. `execution_profile.state`,
  `provenance.origin` and the Session `network` posture are deliberately closed in v1, like
  every other response enumeration except the problem `code`.
- `mode_profile` is the Gateway execution-mode profile (GMP1) the resource was produced
  under: its ID (`gateway-mode-local-v1` or `gateway-mode-air-gapped-v1`), mode, digest and the
  store `binding_epoch` recorded in the producing commit's evidence. `Session` and
  `AuthoringContext` report the current binding; only `Session` adds the operator's
  `network_grants` and the Principal's `network` (`absent`
  in Air-Gapped mode; in Local mode `capability-granted` only for a Principal holding
  `gateway.network.v1`, a capability that authorizes no operation in v1, otherwise `denied`). An
  `Export` (`GET /v1/me/exports/{export_id}`) lists every produced-under binding in
  `produced_under_mode_profiles`. GMP1 profiles are
  composition-verified, never installed or qualified, and carry no reproducibility claim. Their
  public declaration is `execution-mode-profiles.json` (closed schema
  `execution-mode-profiles.schema.json`); `mode_profile_digest` is
  BLAKE3(UTF-8 `PiglorOS.GatewayModeProfile.v1` || 0x00 || canonical GMP1 bytes). The checker
  pins each profile's rotation chain: every revision's digest, oldest first, each
  revision naming its predecessor as `previous_mode_profile_digest`. The examples under
  `examples/` and the gateway-client-conformance fixtures name the head; a frozen example under
  `compatibility/examples/` may name any revision of the chain, because rule 6 freezes its wire
  validity, not what the current release serves.
- The Scenario Room routes are served: `createScenarioRoom`, `deriveScenarioRoomRevision`
  and `getScenarioRoomRevision`, each under its own grant (`scenario-room.create`, `.derive`,
  `.read`). Every `persona` participant must be an actor the Principal's grant covers, and
  `governance_ref` must be the host's governance record: the optional `governance_record_id` of
  the Local Principal provisioning document. A room may name only Plugins of the reviewed host
  catalogue the Gateway ships: `gateway-world-actions`, `society-area-a`, `society-area-b` and
  `society-area-c`, each `0.1.0`. The `scenario-room-society` example shows the room a Fork
  needs, which names all four (see [Society areas](#society-areas)). Each room is one Timeline,
  and the revision's `commit` is its `room.revision.v1` Event. `privacy_export_ref` must name a consent the
  acting Principal holds (the `consent_ref` of its `consent.granted.v1` Event): one it does not
  hold is `403 consent-invalid` and a revoked one `403 revoked`, checked under the operation's
  permit, so a revocation takes effect from the next room operation. The check precedes the
  Idempotency-Key lookup, so even an exact retry after the consent was revoked is `403 revoked`:
  a revoked consent stops all protected work on the room, replays included. The consent need not
  match the room's purpose or data categories. A room's Timeline is a root
  Timeline that the acting entity owns: it shares the root-Timeline ceiling, its
  `room.revision.v1` and `room.request.v1` Events are readable through
  `GET /v1/timelines/{timeline_id}/events` with the `timeline.events.read` grant, and an erasure
  of that entity reaches it, because in v1 one Principal uses it. After that,
  `getScenarioRoomRevision`, `deriveScenarioRoomRevision` and an exact retry of the request that
  created the room answer its maker `410 deleted`, after the authority decision and the consent
  check.
- A room may ask for no backup of its resident keys with `resident_key_backup`, whose only value
  is `none`; any other value, `null` included, is `400 invalid-request`. The descriptor has the
  member only when the room set it, so a room without it keeps its bytes and its
  `descriptor_hash`. The choice is fixed when the room is created: a derived revision may repeat
  it, or leave it out and keep the room's own value, and one that names `none` for a room that did
  not set it is `400 invalid-request`. The Gateway records the choice; it assigns no room keys yet.
- A malformed body, a missing or malformed `Idempotency-Key` and a malformed room ID are
  `400 invalid-request` before the authority decision and before any lookup; every other
  answer of a room operation follows the decision. An `Idempotency-Key` of a room operation is
  claimed once, as a plain Event on the host's request Timeline for a creation, or on the room's
  own Timeline for a derive, and stays claimed for that Timeline's lifetime. A refused request, a
  stale derive and a ceiling refusal
  claim nothing, so the key stays free for another request. A derive whose parent is not the
  head is decided before any key lookup or claim: it answers with the revision already derived
  from that parent (`200`) when it hashes like that revision, and is
  otherwise `409 append-conflict`, even when its `Idempotency-Key` was used for a different
  request, which would else be `409 idempotency-conflict`. A new room's ID is its claim's Event ID, so a retry after an interrupted attempt finishes the same
  room. A creation claims on the host's request Timeline (at most one claim per room, so the
  root-Timeline ceiling of 64 keeps it far below its Event ceiling); a derive claims on the room's
  own Timeline, which holds its claims and revisions, so a room holds at most half of
  `events_per_timeline` revisions. A ceiling is a permanent `429 resource-limit-exceeded`
  (`retryable: false`), as on every other route. Finding a claim reads its Timeline once, since
  the host has no entity index.
- A `ScenarioRoomRevision` is `principal-authored`. Its `provenance.digest` is
  BLAKE3(UTF-8 `PiglorOS.GatewayScenarioRoomRevision.v1` || 0x00 || the 32 bytes of
  `descriptor.descriptor_hash` || the 16 big-endian bytes of `commit.event_id` decoded as a
  Crockford base32 ULID), in lower-case hex. `rule_set_hash` is BLAKE3 of the canonical JSON rules
  array. `descriptor_hash` is BLAKE3 of the canonical descriptor object before that hash is
  added. `plugin_composition_hash` depends on the host's bundled Plugins and cannot be recomputed
  by a client. This `provenance.digest` is what
  `createDecisionPreview` binds as `scenario_room.digest`.
- `execution_profile` is EPF1-only: `state: installed` with a `profile_id` and its raw EPF1
  `profile_digest`, or `state: unavailable` with `reason: not-installed`. Every Gateway resource
  reports `unavailable`, except a Decision Preview, a Fork, an ensemble and a Replay, which report
  the EPF1 they were admitted under; a later revocation or uninstall changes none of them. Preview evidence
  reports that of the preview or ensemble only while it is installed. The release composition
  registers the live Gateway action entry and the three society area Plugins only when it was
  started with `--allow-positive-registration` over an installed live profile; otherwise fresh
  preview requests fail with `409 incompatible-profile`. If an area Plugin does not register, fresh
  Decision Preview, Fork and ensemble requests are `409 incompatible-profile` and actions are still
  admitted.
- A request body is `application/json` (`content-type: application/json`; any other type is
  `415 invalid-request`).
- A success body is `application/json`, except `getExportMember`, whose body is the member's
  canonical CBOR (`application/cbor`); every failure, including unknown paths (`404`), unserved
  methods (`405`) and oversized bodies (`413`), is `application/problem+json`.
- `x-pigloros-limits` states every normative request and response limit with its value, unit,
  scope, `surface` (`served` or `draft`), `direction` and enforcement: a `schema` limit by the
  named schema keywords, a `runtime` limit by the named problem. The direction says how a served
  limit may move within v1: a `request` limit bounds what a client sends and may only grow, a
  `response` limit bounds what a client receives and may only shrink, and a `both` limit bounds a
  value that travels both ways and is fixed.
- Events are ordered by Timeline sequence (`seq`), never by wall time. Values the Gateway defines
  that must replay deterministically are integers (micro-units where fractional), never JSON
  numbers. World Plugin values are the exception:
  - `WorldActionV1.params` and World Projection values (`pos_*`, `vel_*`, `orient_*`,
    `sensor_value`) are JSON numbers;
  - World unsigned integers (`WorldActionV1.tick`, `catalogue_version`, and the Projection's
    `tick`, `step_index` and `observation_seq`) may exceed 2^53, beyond what a JSON number holds
    exactly.

  These values replay from the Event's canonical CBOR (WAC1, WOB1), never from JSON.

## From start to finish

One actor previews a decision, submits one action, forks the factual Timeline twice and compares
the two Forks. Every request goes to the loopback listener and names the acting entity in
`x-piglor-actor-entity`, except the action of step 6, which names it as the body's `entity_id`;
every `POST` also carries its own `Idempotency-Key`. There is no access token (see
[Problems](#problems)).
[`examples/`](examples/) holds a golden request and response for each operation.

**What the operator sets up first.** The Local Principal with the actor's entity id and the
grants of the steps below; a governance record; a recorded World body; the Local erasure
authority; the installed deterministic profile of the bound mode (`deterministic-local-v1` or
`deterministic-air-gapped-v1`), which steps 5 and 7 name; an installed live profile with
`--allow-positive-registration`; and one consent of the actor for itself with purpose
`operation`, data categories `fork`, `ensemble` and `export`, and with Forks and export
permitted. The operator hands two ids to the person:

- **The actor id.** No route gives it to a client that lacks it: every protected operation,
  `GET /v1/session` included, needs the header. The operator takes it from the Principal's
  `actor_entity_ids`. Once a client has one, `principal.entity_ids` of the Session lists all.
- **The consent reference** to name in a room (`privacy_export_ref`). `Session.consents` lists the
  actor's consents with their `state` and `export_permitted`, but not their purpose, their data
  categories or whether they permit Forks, so a client that holds several cannot choose one.

**Step 7 needs that whole set-up** (see
[Forks, ensembles and Replays](#forks-ensembles-and-replays)). A client whose `createFork` is
refused skips steps 7 to 9, still finishes with step 10, and then reports the walkthrough as
failed.

1. `GET /v1/session`. Read `mode_profile.mode` (`local` or `air-gapped`), `grants` and `consents`.
   The `profile_id` of steps 5 and 7 is `deterministic-local-v1` or
   `deterministic-air-gapped-v1`. No route lists the installed profiles; one that is not installed
   is `409 incompatible-profile`.
2. `GET /v1/authoring-context`. Read `governance_record_id`, `admitted_plugins` and
   `world_bodies`.
3. `POST /v1/scenario-rooms` with a `descriptor` like that of the `scenario-room-society` example:
   the four Plugins of `admitted_plugins`; the actor as a `persona` participant and exactly one
   `society` participant, whose `entity_id` is a ULID you make and that stands for no person;
   `intervention_policy` 1; a `max_ticks` at least 1 plus the horizon of step 7; `rules` and
   `initial_conditions` may be empty; `governance_ref` from step 2 and `privacy_export_ref` from
   the operator. Keep the answer's `id`, `revision` and `provenance.digest`.
4. `POST /v1/preferences` and `POST /v1/option-specs`. Keep `id`, `revision` and `digest` of each.
5. `POST /v1/decision-previews` with `schema_version` 1, `scenario_room` (the three values of
   step 3, `digest` being the room's `provenance.digest`), `preference`, `option_spec` and
   `profile_id`. The `202` receipt's `request_id` is the `preview_id`. Poll
   `GET /v1/decision-previews/{preview_id}` until `state` is `committed`.
6. `POST /v1/decision-previews/{preview_id}/actions` with `observed_seq` 0 and a World action
   (below). The receipt's `timeline_id` is the factual Timeline and its `seq` is 1.
7. `POST /v1/decision-previews/{preview_id}/forks`. The one action is one Tick of the factual
   Timeline, so the Fork's three Ticks are 2, 3 and 4:

   ```json
   {
     "parent_cut": {"timeline_id": "<step 6 timeline_id>", "seq": 1},
     "horizon_ticks": 3,
     "profile_id": "deterministic-local-v1",
     "label": "Ordinary",
     "interventions": [
       {"ordinal": 0, "effective_tick": 2, "target_entity_id": "<society entity_id>",
        "field": "signal_a", "operation": "set", "value_micro": 250000}
     ]
   }
   ```

   The receipt's `request_id` is the `fork_id`. Poll `GET /v1/forks/{fork_id}` until `state` is
   `complete` (or `incomplete` or `failed`, with `failure`), then keep its `timeline_id`.
8. `GET /v1/timelines/{fork timeline_id}/events?from_seq=2`, the cut's `seq` plus 1, for the Events
   the Fork committed (`events-counterfactual-fork` example). Follow `next_from_seq` while
   it is not null.
9. Repeat steps 7 and 8 with `"value_micro": -750000` and another `label` for the adversarial
   condition, and compare the two Forks Tick by Tick: the n-th group of three area Events after
   the cut is Tick 1 + n of either Fork (see [Society areas](#society-areas)). `createEnsemble`
   takes both conditions as one request instead (one of them `adversarial`);
   `GET /v1/ensembles/{ensemble_id}/result` compares them once both ended.
10. To finish, which needs nothing from steps 7 to 9: `POST /v1/me/exports`, then `GET` the export and its members; only then
    `POST /v1/me/consent-revocations`, because export members are refused once their consent is
    revoked; then `POST /v1/me/erasures`.

**The World action** of step 6 is a `SimulatedActionRequest` with `entity_id` the actor,
`event_type` `world.action.v1`, `capability` `world.action.v1.submit` and this `payload`:

| Member | Value |
|---|---|
| `actor_entity_id` | the actor, equal to `entity_id` |
| `body_entity_id` | one of `world_bodies` of step 2 |
| `action_kind` | `impulse` or `target_velocity` |
| `params` | two JSON floats, X and Z in metres per second, such as `[0.5, 0.25]` |
| `action_scope` | 0 |
| `catalogue_version` | 1, the only catalogue the Gateway ships; another is `422 approval-rejected` |
| `tick` | any unsigned integer, such as 1; the Gateway records it, does not check it and does not number Ticks by it |

**A refused action.** To see one, send step 6 again with a new `Idempotency-Key`, `observed_seq`
1 and `catalogue_version` 2: `422 approval-rejected`. It commits nothing, so step 7 is unchanged,
and it counts against `simulated_actions_per_minute`.

## Consent for each step

A request names a consent only twice: a room's `privacy_export_ref` and the `consent_ref` of a
revocation. Every other check uses consents the host already knows. A consent that does not cover
a step is `403 consent-invalid`, a revoked one `403 revoked`.

| Step | Grant | Consent that must hold |
|---|---|---|
| Session, authoring context | `session.read` | none |
| Create or derive a room | `scenario-room.create`, `.derive` | `privacy_export_ref` names a consent the acting Principal holds, not revoked |
| Read a room | `scenario-room.read` | none of its own |
| Preference and OptionSpec | `preference.*`, `option-spec.*` | none of their own |
| Preview, create and read | `decision-preview.create`, `.read` | the room's consent, not revoked |
| Simulated action | `world.action.v1.submit` | the preview's consent, which is the room's, not revoked |
| Fork or ensemble | `fork.create`, `ensemble.create` | two: the room's consent, which must permit Forks, and a consent with purpose `operation` and data category `fork` or `ensemble`. The actor is the subject of both and owns the factual Timeline |
| Read a Fork or ensemble, list or project its Fork Timeline | `fork.read`, `ensemble.read`, `timeline.events.read`, `timeline.projection.read` | both consents of the Fork or ensemble, not revoked |
| Create an export, read a member | `export.create`, `export.member.read` | a consent with purpose `operation`, data category `export` and export permitted, whose subject is the actor |
| Export status, revocation, erasure | `export.read`, `consent.revoke`, `erasure.request`, `erasure.read` | none: no consent can refuse them |

The operator may also put any other operation under a consent. Such a consent has the operation's
purpose and, as a data category, its resource, and its revocation then refuses that operation.

## Preferences and OptionSpecs

`POST /v1/preferences`, `POST /v1/option-specs` and their
`GET .../{id}/revisions/{revision}` reads are served. Both resources are user-authored and
subject-scoped: the subject is the acting entity (`x-piglor-actor-entity`), which the Local
Principal's grant must cover, and the operations need the grants `preference.create`,
`preference.read`, `option-spec.create` and `option-spec.read`. A request carries
`schema_version: 1`; any other version is `400 unsupported-version`.

- **Revisions.** Without `parent` a request creates revision 1 of a new resource; with `parent`
  it creates the next revision, and `parent` must name the current head (`409 append-conflict`
  otherwise). A stored revision never changes. Identical content is never deduplicated: an exact
  retry under the same `Idempotency-Key` returns the original revision (`200`), the same key with
  another request is `409 idempotency-conflict`.
- **Limit.** A subject holds at most `gateway_revisions_per_subject` (4,096) revision keys over
  its whole life, Preferences and OptionSpecs together and erased ones included, because one
  erasure names every key of the subject. A create from a subject that holds that many is a
  permanent `429 resource-limit-exceeded` (`retryable: false`) after the other checks; an exact
  retry of an admitted request is still answered.
- **Frozen subject.** While an erasure request of the subject holds it at or past its access
  freeze, a create is `403 deleted` (`retryable: false`), an exact retry included; reads of
  present revisions are unaffected. If the host cannot read the erasure state, the create is a
  retryable `503 temporarily-unavailable`, never admitted unfenced. The refusal ends when the
  request leaves that held state: its receipt, its rejection, or the revocation of the bundle it
  is pinned to. A failed attempt alone does not end it.
- **Erasure.** Erasing a revision also rewrites the request digest its idempotency record kept,
  which is derived from the content, to a constant, so no byte derived from the erased values
  survives. A retry from the subject under that `Idempotency-Key`, with any request, then answers
  `410 deleted`; a retry from another entity is `409 idempotency-conflict` and never learns of the
  erasure.
- **Views.** A revision is answered only to its subject; any other caller, and an unknown or
  foreign parent, gets `404 not-found-or-unavailable`. A revision its subject erased answers
  `410 deleted` to that subject from a payload-free tombstone (resource, revision, subject and
  digest) and `404` to everyone else; no erased value is reconstructed. The Gateway keeps the
  revisions in its own store, outside every Timeline, with the execution-mode binding their
  commit recorded (`mode_profile`).
- **Encryption.** The Gateway keeps the content of a revision encrypted under its subject's
  person key, which the subject's first create assigns. A Gateway without resident keys has no
  such key: a create is `409 incompatible-profile` and stores nothing, never clear text. While no
  key can be given, as while an earlier one of the subject waits to be destroyed, a create is a
  retryable `503 temporarily-unavailable`. A revision whose key is no longer active, as from the
  moment an erasure of its subject makes it pending, answers like an erased one: `410 deleted` to
  its subject, a deleted input of a Decision Preview and an erased revision of an export.
- **Digests.** `digest` is BLAKE3 of the ASCII domain tag
  `PiglorOS.GatewayPreferenceRevision.v2` or `PiglorOS.GatewayOptionSpecRevision.v2`, a 0x00
  byte, and the revision's canonical bytes: the RFC 8949 §4.2.1 deterministic CBOR array
  `[schema_id, schema_version, id, revision, parent_revision, subject_entity_id, entries, blind]`.
  `blind` is 32 random bytes of the revision, a CBOR byte string here and shown in lower-case hex
  as the member of that name, so a `digest` that stays in a tombstone, a Decision Preview or an
  older database can't be used to test a guessed content. A revision shown without `blind` keeps
  the earlier rule, the tag ending in `.v1` and the array without `blind`; the Gateway makes only
  revisions with it. In the array,
  `schema_id` is the literal `$id` URN of the revision schema
  (`urn:pigloros:gateway:v1:schema:preference-revision` or
  `urn:pigloros:gateway:v1:schema:option-spec-revision`), IDs are canonical ULID text and
  `parent_revision` is null for revision 1. A Preference entry is
  `[dimension, weight_micro]`, ordered by `dimension`; an OptionSpec entry is
  `[key, label, tags, lean_hint_micro, coordinates]` in the authored order, `tags` in byte
  order, an absent `lean_hint_micro` or `coordinates` null and `coordinates` the array
  `[x_micro, z_micro]`. The answered `weights`, `options` and `tags` follow the same order. A
  `revision-ref` names a revision by `id`, `revision` and this `digest`.
  `provenance.digest` is BLAKE3 of `PiglorOS.GatewayRevisionProvenance.v1`, a 0x00 byte and the
  deterministic CBOR array `[origin, principal_id, subject_entity_id, mode_profile_id,
  mode_profile_digest, binding_epoch, digest]`: text, ULIDs and lower-case hex digests, and an
  unsigned `binding_epoch`. The golden examples carry recomputed values.

## Decision Previews

`POST /v1/decision-previews` (`createDecisionPreview`) and
`GET /v1/decision-previews/{preview_id}` (`getDecisionPreview`) are served, each
under its own grant: `decision-preview.create` (resource `decision-preview`) and
`decision-preview.read` (resource `decision-preview.status`). A preview is the
`pigloros.match-score.v1` Recommendation of the acting entity's own Preference and OptionSpec
revisions, bound to one exact Scenario Room revision and one installed EPF1. Every proposal is
inert, and nothing reaches the real world.

- **Admission order.** A malformed body, a missing or malformed `Idempotency-Key`, a malformed
  ULID, a `schema_version` that is any number other than the integer 1 (`400
  unsupported-version`; one that is no number is `400 invalid-request`), an oversized body (`413`)
  and another content type (`415`) are answered before the authority decision. After the
  decision the Principal takes one of four in-flight slots (`principal_concurrent_operations`);
  a fifth concurrent request, an exact retry included, is a retryable `429` without
  `Retry-After`. The claim of the key is then looked up: the same key with another request is
  `409 idempotency-conflict`. A fresh request passes, in order, the profile gate (a `profile_id`
  outside the bound mode's servable set of rule 3, without an installed EPF1 or without an active
  live registration, and `replay-v1`, which only folds committed history, are
  `409 incompatible-profile`; the release composition has an active live registration only when it
  was started with `--allow-positive-registration` over an installed live profile, and otherwise
  every fresh request stops here),
  the room (the revision must exist and its `provenance.digest` must be `scenario_room.digest`),
  the bindings (the Preference and the OptionSpec must be the acting entity's, unerased, with the
  named digests, and the acting entity a `persona` participant of the room) and the room's
  consent. Every room and binding refusal is the same `404 not-found-or-unavailable`, also
  towards the subject of an erased revision. The consent check comes after them, so a `403`
  reveals no more than a `202` would.
- **Commit.** One store command re-runs the claim lookup and the room and binding checks,
  applies the per-minute quota (`principal_admissions_per_minute`: the 33rd new claim of a
  Principal in a fixed one-minute window is a retryable `429` with `Retry-After` until the window
  closes; exact retries and refused requests are not counted) and the store ceiling, then
  appends a `preview.request.v1` claim and its `preview.result.v1` result to the host-owned
  `decision-previews` Timeline. The preview ID is the claim Event's ID. With the single Local
  Principal both quotas are in effect host-wide.
- **Idempotency.** An exact retry (the same key and request) re-checks the room's consent (a
  revoked one is `403 revoked`, recorded as a denial, and nothing is appended), finishes an
  attempt the host interrupted between its two appends, and answers the original `202` receipt
  bytes, also after a restart. "The same bytes" holds whenever a retry is answered `202`; a retry
  can still be refused by the authority, the consent, a bound or an unavailable host. When the
  result append fails after the claim committed, the claim stays: a host that cannot answer
  (erasure containment unavailable, a stale execution-mode binding) is a retryable
  `503 temporarily-unavailable`, and any other store failure is `500 internal-safe-failure`;
  either way an exact retry with the same key finishes the preview.
- **Receipt.** `request_id` and `operation_id` are both the preview ID, `operation_url` is
  `/v1/decision-previews/{preview_id}`, `idempotency_key_digest` is BLAKE3 of the key bytes, and
  `bound_inputs` is exactly `scenario_room`, `preference`, `option_spec` (the request's
  digests), `execution_profile` (the raw EPF1 digest) and `mode_profile` (the GMP1 digest of the
  binding the claim committed under).
- **Timeline.** `decision-previews` is a host Timeline: its identity is derived, it is opened by
  the first admission, and every client route answers for it exactly as for an unknown Timeline;
  it does not count against the root-Timeline ceiling. Each preview uses two Events, so a store
  holds at most `decision_previews_per_store` (5,000) previews; a fresh request beyond that is a
  permanent `429 resource-limit-exceeded` (`retryable: false`).
- **Read.** A preview is answered only to the Principal and actor that admitted it; any other
  caller and an unknown ID get the same `404`. The room's consent is re-checked on every read.
  `state` is `admitted` (no result yet, `generation` 1), `committed`, `failed` or `degraded`
  (`generation` 2). `committed` names the `preview.result.v1` Event (its `next_cursor` is null:
  no client reads the Timeline). `factual_timeline_id` is the preview's factual Timeline once the
  first simulated-action attempt opened it, even when that attempt was refused, and null before
  (see [Simulated actions](#simulated-actions)). `last_action` is the receipt of the highest-`seq`
  `world.action.v1` Event of the preview's actor on that Timeline; it is absent while the
  Timeline is empty, and is withheld as `{member: "/last_action", reason: "unavailable"}` (state
  `partial`) when the Timeline holds too many or too large Events to find it within the read's
  byte and time bounds, and as reason `deleted` once the factual Timeline is erased. The preview
  itself is still answered. `failure.code` is `input-deleted` when an input was erased
  before an interrupted attempt was finished. `uncertainty` is `unavailable` and `calibration`
  is `unavailable` with reason `no-resolved-predictions`: no result claims calibration.
- **Degradation.** The result Event records no score, winner or margin, so a read recomputes the
  Recommendation from the bound revisions. Once a Preference or OptionSpec revision of a
  computed preview is erased, the preview is `degraded`: `recommendation` is
  `{"status": "withheld"}` and `availability` withholds `/recommendation` with reason `deleted`
  (state `partial`); `committed` and the input refs stay. A `failed` preview stays `failed` and
  `available`. Degradation writes no Event, so `generation` does not change.
- **Match Score.** An OptionSpec tag matches a Preference dimension when the two are
  byte-identical. An option with `n` matched tags whose weights sum to `S` scores 0 when `n` is
  0, else `sign(S) * floor((2|S| + n) / (2n))` micro-units (the mean, rounded half away from
  zero); unmatched tags do not dilute it, and `lean_hint_micro` and `coordinates` are not used.
  When no option matches, the Recommendation is `insufficient-evidence`. Otherwise `scores` lists
  every option in authored order, `margin_micro` is the largest score minus the second-largest,
  `toss_up` is `margin_micro < 20000`, and `option_key` is the unique best option, or null for a
  Toss-up. The function is frozen: any change to an output is a new function ID.
- **Provenance.** `provenance.digest` (`host-derived`) is BLAKE3 of
  `PiglorOS.GatewayDecisionPreviewProvenance.v1`, a 0x00 byte and the deterministic CBOR array
  `["host-derived", principal_id, actor_entity_id, preview_id, claim_payload_digest,
  result_payload_digest | null, mode_profile_id, mode_profile_digest, binding_epoch]`: IDs as
  ULID text, digests as lower-case hex and the epoch as an unsigned integer. The payload digests
  are BLAKE3 of the claim and result Event payloads, so the digest changes once, when the result
  commits. `mode_profile` is the binding the claim's commit recorded. The golden examples carry
  recomputed values.

## Simulated actions

`POST /v1/decision-previews/{preview_id}/actions` (`submitSimulatedAction`) is served. It submits
one typed `world.action.v1` action of a `committed` Decision Preview to the preview's factual
Timeline. A Simulated Action changes simulation state only: nothing reaches the real world, and
no route creates an Actuation.

- **Grants.** The operation needs the grant `world.action.v1.submit`, and the request's
  `capability` is that constant. `entity_id` is the acting entity, which the Local Principal's
  grant must cover. It must equal `payload.actor_entity_id` and the actor of the preview. A
  request needs an `Idempotency-Key`.
- **Order of answers.** A host without a Local Principal answers `401` before reading the body.
  Then, before the authority decision, the request is decoded: an oversized body is `413`, another
  content type `415`, and a malformed body, a missing or malformed `Idempotency-Key`, a malformed
  `preview_id` or `entity_id`, an `event_type` other than a `world.action` version or a
  `capability` other than `world.action.v1.submit` is `400 invalid-request`. Another
  `world.action` version (matching `world.action.v<n>` with no leading zero, `world.action.v0`
  included) is `400 unsupported-version`. The structure is checked next: an `entity_id` that
  differs from `payload.actor_entity_id`, or a payload the Gateway refuses (such as an integer
  `params` member or an unknown `action_kind`), is `422 admission-rejected`. The authority
  decision follows (`401`, `403 unauthorized`, `403 revoked`, the denial-record `429` and `503`).
  After it action admission must not be latched (see *Purge and readiness* below). The Principal
  then takes one of four in-flight slots (`simulated_action_concurrent_operations`); a fifth
  concurrent request, an exact retry included, is a retryable `429` without `Retry-After`. The
  preview is then looked up: an unknown preview, another Principal's, a preview of another actor
  and a preview that is not `committed` all answer the same `404 not-found-or-unavailable`. The
  preview's consent is checked next, and a revoked one is `403 revoked`, also for an exact retry.
  One store command then answers, in
  order, `403 deleted` for an erased factual Timeline, the exact retry (`200`),
  `409 idempotency-conflict`, `409 append-conflict` for an absent factual Timeline,
  `409 incompatible-profile` for a live profile the current trust policy refuses, the per-minute
  quota and the Timeline ceilings (`429`), the ActionApprover (`422 approval-rejected`) and the
  commit (`201`). A refused live profile leaves no Event, no factual Timeline and no quota count.
  A stale `observed_seq` of a recorded factual Timeline is answered by the commit, so it gets the
  refusal too. On a host without a World composition, the `404` above and any request that finds no
  receipt, a stale observation included, are `409 incompatible-profile`; the live profile, quota,
  ceiling, approver and commit steps never run.
- **The release composition.** The release composition installs a World composition only when it
  was started with `--allow-positive-registration` over an installed live profile; otherwise no
  fresh action is admitted: an exact retry of an accepted action answers `200`, and a request that
  finds no preview or no receipt is `409 incompatible-profile` (`retryable: false`).
- **The factual Timeline.** The factual Timeline of a preview is derived from its `preview_id`
  and owned by the preview's actor. It is created by the first attempt that passes the ceilings,
  before approval and commit, so a first attempt that the approver or a later check refuses
  leaves an empty factual Timeline: it still counts against the ceilings, `getDecisionPreview`
  reports its `factual_timeline_id`, and the next attempt finds it with Logical Head 0. It is an
  ordinary root Timeline of its actor: `listEvents` reads it, `appendSignal` and `submitAction`
  can append to it, and a foreign append moves its Logical Head, so the next simulated action
  with the old `observed_seq` is `409 append-conflict`. An erasure of the actor freezes it, and
  every later action is `403 deleted`. Each Principal may hold `factual_timelines_per_principal`
  factual Timelines that can still be read; an erased one, or one whose key is lost, doesn't count.
  With the single Local Principal that is host-wide. A
  factual Timeline also counts against `root_timelines`, and it holds at most
  `events_per_timeline` Events. Each refusal is a permanent `429 resource-limit-exceeded`
  (`retryable: false`).
- **Request.** `observed_seq` is required: it is the factual Timeline's Logical Head as the client
  observed it, `0` before the first action. The Gateway never substitutes the head it reads, so a
  moved head is `409 append-conflict` and nothing is committed. A first attempt with a
  `observed_seq` other than `0` is `409 append-conflict` and creates nothing.
- **Quota.** A fresh attempt counts against `simulated_actions_per_minute` once the preview and
  Timeline checks pass: the 61st attempt of a Principal in a fixed one-minute window is a
  retryable `429` with `Retry-After` until the window closes. An attempt that a ceiling, the
  approver or the commit later refuses is counted; exact retries and requests refused earlier are
  not.
- **Receipt.** A `201` carries a `CommittedEventReceipt` of the committed `world.action.v1`
  Event. Its `next_cursor` continues `listEvents`: read
  `GET /v1/timelines/{timeline_id}/events?cursor=<next_cursor>` for what follows the Event, or
  `from_seq` for the Event itself. `next_cursor` is null when the host binds no inventory
  generation. Like every `listEvents` cursor it is bound to the host's erasure inventory
  generation, which moves with every root Timeline creation, so it can become `409 append-conflict`
  and is then replaced by a fresh `from_seq` read. The receipt names no Projection cut.
- **Exact retry and the window.** Within seven days of its commit (`action_idempotency_window`)
  the same key and request answer `200` with the same `timeline_id`, `event_id`, `seq` and
  `event_schema_id`, without re-running approval, and without counting against the quota. The
  `next_cursor` of the `200` is regenerated under the current inventory generation, so its body
  is not byte-identical to the `201`. The same key with another request (another `observed_seq`
  included) is `409 idempotency-conflict`. After the window the same request is a fresh attempt,
  and its `observed_seq` names a head the original commit already moved past, so it is
  `409 append-conflict`, never a second commit. A retry on an erased factual Timeline is
  `403 deleted`, and one after the preview's consent was revoked is `403 revoked`.
- **Indeterminate commit.** A `503 temporarily-unavailable` (`retryable: true`) can follow a store
  failure whose command may still have committed. A retry with the same key returns the committed
  receipt or admits the action once.
- **Purge and readiness.** The Gateway deletes expired action receipts in the background and
  deletes each one within an hour after its seven-day expiry. A purge pass that fails, or
  misses its time budget, latches action admission until a later pass succeeds, and at start-up
  until a first pass leaves no receipt overdue. While it is latched, `submitSimulatedAction` and
  `POST /v1/timelines/{timeline_id}/actions` answer `503 temporarily-unavailable`
  (`retryable: true`) before attempting anything: a client retries later. Reads and every other
  route stay available.

## Preview evidence

`GET /v1/decision-previews/{preview_id}/evidence` (`getPreviewEvidence`) is served on the loopback
router, on Linux. It takes `ensemble_id`, `cursor` and `knowledge_cursor`; an unknown or repeated
query member, or a cursor without `ensemble_id`, is `400 invalid-request`. Without `ensemble_id`
it answers the preview part only: `forks`, `reactions` and `knowledge` are empty. It needs the grant
`preview-evidence.read` (resource `decision-preview.evidence`), with `ensemble_id` also
`ensemble.read`, and only the preview's acting entity may read it. A score or a weight is not part
of the evidence; it is read from the preview, Preference and OptionSpec routes.

- **Envelope.** `id` is the preview ID and `generation` the preview's. `mode_profile` and
  `execution_profile` are the ensemble's binding with `ensemble_id`, else the preview's.
  `provenance.digest` is a domain-tagged hash over the preview's digest and, with `ensemble_id`,
  the ensemble claim ID and, for every Fork in ordinal order whether included or not, its ordinal,
  state, `fork_generation` and disclosed result digest, each null written as CBOR null. It covers
  no digest of a withheld Event. The digest is BLAKE3 over
  `PiglorOS.GatewayPreviewEvidenceProvenance.v1` and one zero byte, then the canonical CBOR array
  of the preview's digest and either null or the array of the ensemble claim ID and every Fork's
  `[ordinal, state, fork_generation, result digest]`. IDs are ULID text, digests lower-case hex
  text and ordinals and generations unsigned integers.
- **Reactions.** A reaction is an Event that a simulation rule wrote; a signal a client posted is
  never one. `kind` is that of the Driver that recorded it, not of the Event type name. At launch
  only the three society areas' Drivers record in a Fork, so every reaction is `society-signal`;
  `agent-reaction` is held for a later design. A Plugin update since the run withholds no
  reaction. An Event the reader may not read is no reaction, and no other reaction names it or
  counts it. An input from before the cut is listed or counted only when it stands for an Event the
  reader may read. So a record from before the cut that isn't bound to such an Event (a step,
  snapshot or fold) is left out and not counted, and `inputs_total` can be 0, unlike such a record
  made inside the Fork, which shows as `other`.
  `inputs` holds the last 16 of the `inputs_total` inputs: `other` inputs by class, then Fork
  changes in plan order, then Events by `seq`. So the change a rule took its value from is kept. A
  Driver's own step is not an input. Declared inputs of that step, when a Driver declares any,
  arrive later as a separate optional member, so `inputs_total` keeps its meaning. `inputs` say what
  a rule read; they are not a claim that one thing causes another. An `other` input carries its
  dependency class and no digest, and a reaction carries no node digest.
- **Knowledge.** One entry per area of every included Fork: the Event types it may write and
  reads, the range `from_seq` to `through_seq` of the Events it was given before the last committed
  Tick, and the last 8 of its `changes_total` changes, without `rationale`. Only `basis: derived`
  is sent; `recorded` is held for a later design, with its four members null. It is empty, and
  listed in `availability` as `unavailable`, when the installed Drivers are not those of the run,
  when an entry would name more than 32 Event types in `writes` or `reads`, or when the room does
  not name exactly one `society` participant: no list is ever cut.
- **Plugins.** `release_digest` is null for a bundled Plugin. `capability_set_hash` and
  `may_write` say what a Plugin may write, not which code ran; both are null for every Plugin when
  the installed composition is not the room revision's. `trust_state` is today's.
- **Missing states.**

  | State | Answer |
  |---|---|
  | Missing, another Principal's or actor's preview, or an ensemble of another preview | the same `404 not-found-or-unavailable` |
  | No `preview-evidence.read`, or no `ensemble.read` with `ensemble_id` | `403 unauthorized` |
  | With `ensemble_id`, no Event-read grant | `200`; `reactions` and `knowledge` empty and listed once each in `availability` as `unauthorized` |
  | A consent revoked or invalid: the preview's, with `ensemble_id` also both of the ensemble's | `403 revoked` or `403 consent-invalid` |
  | Preview not committed, or failed | `409 preview-not-ready`, retryable only while it may still commit |
  | With `ensemble_id`, the parent Timeline, a Fork Timeline or the request content erased | `410 deleted`, before consent is checked |
  | A Preference or OptionSpec revision erased, or without `ensemble_id` the factual Timeline | `200`; `claims.replay_claim` weakens to `unverifiable-artifacts-missing`, unless it is already `incompatible-profile`; with `ensemble_id` each Fork keeps its own `replay_claim`, `reactions` and `knowledge`; without it, `reactions` listed in `availability` as `deleted` |
  | The EPF1 is not installed (the ensemble's, or without `ensemble_id` the preview's): one read of the current trust policy admits none of the claim's profile and raw digest, including a trust state that cannot be read at that moment, or, with `ensemble_id`, the host has no admission inputs for that profile. The active registration, the World catalogue and the mode's live profile gate new claims only and change nothing here | `200`; `replay_claim: incompatible-profile`, with `ensemble_id` for every Fork too; `execution_profile.state: unavailable` with `reason: not-installed`; with `ensemble_id`, `reactions` and `knowledge` empty and `unavailable` |
  | With `ensemble_id`, the EPF1 installed but the host's other plan bindings (trust policy, classification bundle, scheduler, numeric profile, budgets, failure policy, fixed policies) do not derive a complete Fork's stored plan | `200`; `replay_claim: incompatible-profile` for the claim and every Fork; `execution_profile.state: installed`; `reactions` and `knowledge` empty and `unavailable`. A changed Plugin composition, Driver target or subscription is not this case: it withholds `knowledge` only. A changed `unknown_edge_policy` or target-schema map withholds nothing |
  | A Fork still running; or every Fork ended and none complete | `409 counterfactual-incomplete`, retryable only while one runs |
  | Every Fork ended and some complete | `200` with the complete ones; the others have `included: false` |
  | A Fork with more declared inputs than `evidence_declared_inputs` | `409 resource-limit-exceeded`, not retryable |
  | The read passes five seconds | `504 temporarily-unavailable`, retryable |
  | The store is busy or closed to this read for now, or the key of a revision cannot be read | `503 temporarily-unavailable`, retryable |
  | A stored record is damaged, or the store reports a fault that can't be told from damage | `500 internal-safe-failure`, not retryable. Damage to a stored value that only the plan digest covers reads as the row on other plan bindings |

  A degraded answer never says `exact`. `claims.replay_claim` is the weakest of three: the
  ensemble's claim, which covers every Fork, shown or not; the preview's, which is `exact`, or
  `unverifiable-artifacts-missing` when one of its inputs or its factual Timeline is erased; and `incompatible-profile`
  when this server cannot check it. Without an ensemble only the last two count. When two rows
  above apply, `replay_claim` follows this rule, and `availability` gives `unauthorized` or
  `deleted` before `unavailable`. Before it answers, the read checks the grants, consent, the Fork
  generations and the redaction generation again; an Event-read grant that covers the Forks at
  only one of the two checks counts as none.
  Calibration and uncertainty are `unavailable` until something measures them.
- **Pages.** `cursor` pages `reactions` by Fork ordinal, then `seq`; a page ends at 1,024
  reactions, before 1 MiB or at the end of a Fork. `knowledge_cursor` pages `knowledge` by Fork
  ordinal, `entity_id` and `writes`; a page takes at most 512 entries or 512 KiB, and reactions
  fill the rest of the 1 MiB. Each page holds at least one item. The two move separately, and a
  list asked for without its cursor starts at its first page. A cursor is opaque; one this server
  could not have written, or with a number out of range, is `400 invalid-request`. A cursor binds the preview, the ensemble, a hash of every Fork
  generation and the redaction generation. A changed Fork generation is
  `409 mixed-fork-generation`, a changed redaction generation `409 append-conflict`. Both also
  hold without a cursor, when the change falls between the two checks, and a Fork whose stored
  generation is not the one its ensemble recorded is `409 mixed-fork-generation` on any page. A
  cursor of another resource, or sent in the other cursor's parameter, is `400 invalid-request`.
- Evidence is built on every read and stored nowhere. A client does not keep it (see
  [Client cache](#client-cache)).

## Projection

`GET /v1/timelines/{timeline_id}/projection` (`getProjection`) is served. It folds the committed
prefix of a root Timeline, or of the caller's own counterfactual Fork, up to the Projection Cut
`at_seq` with a fresh World reducer, on demand, and answers one page of the entities of that
cut.

- **Grant and filter.** The operation needs the grant `timeline.projection.read`. A World value
  is shown only when the actor's grant also covers `world.action.v1.submit`; otherwise each
  value is withheld as `{member: "/entries/<i>/value", reason: "unauthorized"}` and
  `availability.state` is `partial`. A Fork consent token plays no part.
- **Order of answers.** `401` on a host without a Local Principal; then the request is decoded
  (`400 invalid-request` for a malformed `timeline_id`, `at_seq`, `limit` or `cursor`, an unknown
  or repeated query parameter, a cursor of another Timeline, or a cursor whose cut differs from
  `at_seq`); then the authority decision (`401`, `403 unauthorized`, `403 revoked`, `429`,
  `503`); then one `404 not-found-or-unavailable` for a host Timeline, an unknown Timeline, any
  Fork except the caller's own counterfactual Fork and a cut above the Logical Head; `403
  deleted` for an erased Timeline; `403 revoked` or `consent-invalid` for a consent of the
  caller's own counterfactual Fork that no longer holds; `409
  resource-limit-exceeded` for a prefix above `projection_fold_bytes` (not retryable: every later
  cut of that Timeline is refused too); `504` for a fold that exceeds five seconds (retryable);
  then the page. No partial page is ever answered.
- **The page.** `at_seq` defaults to the Logical Head and `fold_cursor` equals it. `entries` are
  ordered by entity ID, at most `limit` (1 to 100, default 100); a page also stops before a 65th
  withheld member and before it would exceed `response_body_bytes`, and its first entry is always
  shown. `next_cursor` is null on the last page; otherwise pass it back as `?cursor=` (with the
  same `at_seq`, if given), which continues the same cut. `state_digest` is the BLAKE3 digest of
  the last World observation projected for the entity or, when its value is withheld, of the
  entity ID alone, and `provenance.digest` binds the Timeline, the cut and every entity of the cut
  with the `state_digest` served for it, so it equals on every page while the
  caller's grant is unchanged. `generation` is `0` for a root Timeline and the committed
  generation for a counterfactual Fork, `execution_profile` is `epf1` `unavailable` (`not-installed`), and
  `mode_profile` is the binding current when the page is computed.
- **No appender.** Every Timeline the Gateway can write folds to an empty page today, because no
  route appends a World observation.

## Forks, ensembles and Replays

`POST /v1/decision-previews/{preview_id}/forks` (`createFork`), `GET /v1/forks/{fork_id}`
(`getFork`), `POST /v1/decision-previews/{preview_id}/ensembles` (`createEnsemble`),
`GET /v1/ensembles/{ensemble_id}` (`getEnsemble`) and `GET /v1/ensembles/{ensemble_id}/result`
(`getEnsembleResult`), `POST /v1/replays` (`createReplay`) and `GET /v1/replays/{replay_id}`
(`getReplay`) are served. Each operation has its own grant, `fork.create` and `fork.read`,
`ensemble.create`, `ensemble.read` and `ensemble.result.read`, `replay.create` and
`replay.read`, with its own resource (`fork`, `fork.status`, ...), so a grant of one operation
never authorizes another. Every operation is loopback-only. The acting entity is named in
`x-piglor-actor-entity`, as for a Decision Preview.

- **The release composition.** The release composition admits and runs Forks and ensembles when
  it has a Local erasure composition, was started with `--allow-positive-registration` over an
  installed live profile and has the requested profile installed. With a Local erasure
  composition but without the rest, every authorized, well-formed, fresh Fork or ensemble request
  is `409 incompatible-profile`, and nothing is claimed. Without one, **Admission** applies.
- **The room.** A Fork or ensemble needs a room revision that names `society-area-a`,
  `society-area-b` and `society-area-c` `0.1.0` and has exactly one `society` participant, and an
  Intervention on `signal_a`, `signal_b` or `signal_c` must target that participant: each of these
  is `422 admission-rejected`. A room whose Plugins are not the four the Gateway ships is
  `409 incompatible-profile`.
- **Cut and Ticks.** `parent_cut.timeline_id` is the preview's factual Timeline: the `timeline_id`
  of a simulated-action receipt, also the preview's `factual_timeline_id`. It must hold an Event.
  Each World action admitted on it is one Tick of it, whatever its payload's `tick` says, and
  nothing else is. So every `seq` from 1 to its Logical Head is a Tick boundary, the receipt's
  `seq` of the latest action among them, and the cut Tick is c, the number of `world.action.v1`
  Events up to `parent_cut.seq`: 1 after the first simulated action. A Fork's Ticks are c + 1 to
  c + `horizon_ticks`. An Intervention's `effective_tick` is one of them, c + `horizon_ticks` may
  not exceed the room's `max_ticks`, and `recomputed_through_tick` uses the same numbers.
- **Resources.** A Fork, an ensemble and a Replay are named by their claim Event ID, which the
  `202` receipt returns in `operation_url`. A Fork is a generation-isolated Fork Timeline of the
  preview's factual Timeline at a Tick boundary; the parent is always that Timeline. An ensemble
  is 2 to 16 member Forks (`ensemble_forks`) that share one parent cut, profile and horizon.
- **Conditions.** An ensemble request lists 1 to 16 `conditions`, each with a `label`, a
  `condition` and 0 to 1,024 `interventions`, and optionally `replicates` (1 to 16),
  `reissue_content_mode` (`recorded`, the default, or `fresh`) and `min_complete` (1 to
  `replicates`, which is its default). An absent `replicates` is the room's declared replicate
  count, or 1 while the room revision has none. It also lists `measures` (see
  **Measures**). Members are ordered by condition, then replicate index, with `ordinal`
  contiguous from 0. Admission refuses each of these as
  `422 admission-rejected`: fewer than 2 or more than 16 members; no `adversarial` condition
  (a declared label with no engine semantics); two conditions without Interventions; a control
  (the condition without Interventions) labelled `adversarial` or with `fresh`; `replicates`
  above 1 without a control; a condition with more `replicates` than the control; `replicates`
  above the deployment cap; and `min_complete` above `replicates`.
- **Measures.** `measures` is required: 0 to 16 (`ensemble_measures`) distinct
  `{state_schema_id, entity_id, field}` items. A measure's index is its position in the array.
  `state_schema_id` and `entity_id` are those of a `getProjection` entry and `field` is a field
  of its State. For a population member, `entity_id` is its handle: its `EntityId` in the room,
  used as sent. `state_schema_id`, `entity_id` and `field` are open identifiers; the server
  accepts the following.

  | `state_schema_id` | `field` | Source unit | Result `unit` |
  |---|---|---|---|
  | `world.body.v1` | `pos_x`, `pos_y`, `pos_z` | metre | `micrometre` |
  | `world.body.v1` | `vel_lin_x`, `vel_lin_y`, `vel_lin_z` | metre per second | `micrometre-per-second` |

  WOB1 `vel_lin_*` are metres per second.
- **Conversion (`measure-micro-v1`).** The input is the `f32` of the entity's last projected WOB1
  payload (canonical CBOR), never the JSON State. The exact rational `value * 1000000` is rounded
  to the nearest integer, ties to even, with no intermediate rounding. A zero result is `0`
  whatever the sign of the input. A result beyond B = 562,949,953,421,311
  (`ensemble_measure_micro_abs`, a sixteenth of the JSON-safe range) is `OutOfRange`, and NaN and
  the infinities are refused.
- **Read point and provenance.** A `complete` member is read on its own Timeline, through the last
  Event committed in its horizon Tick. Per member and measure the result gives `value_micro`,
  `observed_seq` (the sequence of the projected Event the value came from) and
  `observed_in_horizon_tick`, or `unavailable`: `out-of-range` or `entity-absent`. A member that
  is not `complete` has none. A transient read failure writes no result, and the read is retried
  later. `measures_outcome` is `complete`, or `failed` with `input-deleted` or
  `internal-safe-failure`, never retryable, and then no value or statistic is given.
- **Statistics.** Per condition and measure the result gives one distribution per label
  (`strict` or `recorded`) and, when a condition mixed served models, one per model key:
  `count`, `excluded`, `min`, `max`, `sum` and nearest-rank `quantiles` at 100,000, 250,000,
  500,000, 750,000 and 900,000 parts per million, all null when `count` is 0. Paired differences
  from the control give the same statistics per pair label and model keys; a pair is `strict`
  only when both members are. A paired block's `excluded` counts the pairs whose two members are
  both `complete` and either has no value, once each, with the treatment member's reason,
  otherwise the control's; a pair with a member that is not `complete` is not counted. A measure
  with fewer available values than the condition's `min_complete` is `insufficient-members`. A
  sum or difference lies within ±(2^53 - 1).
- **Measure admission.** In this order:

  | Case | Step | Answer |
  |---|---|---|
  | `measures` absent or malformed, more than 16, duplicated, or an item with a missing or extra member | decode, before the next row | `400 invalid-request` |
  | a `state_schema_id` or `field` outside the table above | decode, before the claim | `422 admission-rejected` |
  | a non-empty `measures` without a World-action grant on `parent_cut.timeline_id` | authority | `403 unauthorized` |
  | an `entity_id` with no `world.body.v1` entry in the parent at the cut | the last check, after the Intervention, shape and recording-profile checks | `422 admission-rejected`, naming the measure index |
  | that read exceeds five seconds | the same | `504` (retryable) |

  Within the five seconds, a failing read answers as `getProjection` does, except that an erased
  parent is `404` and a moved Timeline is `409 append-conflict`. An exact retry never reads.
- **Not yet available.** Until the Gateway records counterfactuals, it also answers
  `422 admission-rejected` to a condition without Interventions and a
  condition that carries `replicates`, `reissue_content_mode` or `min_complete` at all, even
  with its default value. These refusals run right after decode, before the authority decision
  and the claim, so such a body is never answered as an exact retry. Every admitted ensemble
  then has one member per condition, and reports `tier` `strict`, `counterfactual_claim`
  `profile-recomputation`, `people_after_cut` `absent`, `condition_index` equal to `ordinal`,
  `replicate_index` 0 and `control_check` false.
- **Labels.** A label or `rationale` of a Fork or ensemble holds no control character: U+0000
  to U+001F and U+007F to U+009F are refused with `400 invalid-request` at decode. The labels
  of the served operations keep their frozen v1 pattern.
- **Tier and claim.** No request carries a tier: `profile_id` fixes it. A `Fork` and an
  `Ensemble` require `tier` (`strict` or `recorded`), `counterfactual_claim`
  (`profile-recomputation` or `recorded-counterfactual`) and `people_after_cut` (`absent` or
  `held-fixed`). An ensemble item also requires `condition_index`, `replicate_index`,
  `counterfactual_claim` and `control_check`, which is true only for the control's replicate 0.
  An ensemble's `counterfactual_claim` is the weakest member claim, `profile-recomputation`
  being stronger than `recorded-counterfactual`, excluding the `control_check` member. A
  recorded Fork or ensemble is replayable exactly from its records; it is not recomputable by
  another party, and deterministic claims do not apply to it.
- **Result.** `getEnsembleResult` answers the ensemble's result: per member its claim, final
  state and reached Tick, per condition and measure the integer statistics and the paired
  differences from the control, and the control's replicate 0 check. Members that are not
  `complete` are listed and excluded from the statistics. Statistics labelled strict use only
  strict-claim members; the recorded control's replicate 0 of a strict ensemble contributes its
  paired difference under the recorded label only. It reads in the order of the other
  reads; an ensemble with no result yet is `404`. The result is written once every member has
  ended, before the ensemble is terminal, and served only once it is terminal. A reader
  whose grant no longer covers a World
  action on the parent Timeline gets no per-member values or per-measure statistics; each
  withheld `measures` member is named in `availability` as `unauthorized`.
- **Admission.** The request records its claim and answers `202`; a worker creates each Fork
  Timeline and recomputes the suffix afterwards. The order is the Decision Preview's: decode
  (`400`, `413`, `415`), the authority decision and the Principal's in-flight slot (`429`), the
  erasure composition (a Gateway without a Local erasure composition answers
  `503 temporarily-unavailable`, not retryable), the claim of the key (`409 idempotency-conflict`
  for another request, `410 deleted` when the subject erased the request content), then, for a
  fresh request, the profile gate (`409 incompatible-profile`), the preview, room and parent cut
  (one `404 not-found-or-unavailable`), the Intervention checks (`422 admission-rejected`), the
  consents (`403 consent-invalid` or `revoked`) and the commit under the quotas (`429`). An exact
  retry re-checks both stored consents and answers `202` with the same bytes. `createReplay` has
  no erasure-composition check and no Intervention check; it checks the one consent of its source
  export, and its receipt's `bound_inputs` are `manifest` and `execution_profile`. The
  `bound_inputs` of a Fork or ensemble receipt are `preview`, the preview's `provenance.digest`,
  `request`, the digest of the stored request, and `execution_profile`.
- **Profiles.** A Fork or ensemble accepts only the bound mode's `deterministic-*` profile with
  an installed EPF1 (strict tier). The recorded tier of the mode's recording profile is not served
  yet, `replay-v1` folds committed history only and every `live-*` profile is refused, all with
  `409 incompatible-profile`. A fresh Fork or ensemble also needs an active live
  registration and a composed World catalogue, and one read of the current trust policy must
  accept both its profile and the mode's live profile; anything else is
  `409 incompatible-profile`. The plan binds the EPF1 values and the trust policy of that read.
  An exact retry depends on none of this. A Replay is served only as `recorded-replay` with an
  installed `replay-v1`; `profile-recomputation`, `cross-profile-conformance` and every other
  pairing are `409 incompatible-profile`.
- **Interventions.** A Fork has 1 to 1,024 Interventions (`interventions_per_fork`). Only `set`
  exists. A request lists them in `(effective_tick, ordinal)` order, and `ordinal` is contiguous
  from 0 within its effective Tick. `rationale` is optional and defaults to `gateway-intervention`.
  The Gateway derives the Intervention's identity, the principal, capability and consent fields,
  the target schema and the value digest; a client never supplies them. `target_entity_id` is a
  participant's `entity_id` or a population member's handle, and is used as sent. An Intervention
  is `422 admission-rejected` when its `effective_tick` lies outside the Fork's Ticks, when `horizon_ticks`
  exceeds the room's `max_ticks`, when its target is neither a participant of the room nor a
  population member's handle, is not declared intervenable by a registered Driver or is consent,
  capability, trust, erasure, Timeline identity or audit state, when the room's
  `intervention_policy` bit 0 (`set`) is clear, and, for every Fork or ensemble request, when the
  room's `intervention_policy` has a reserved bit (1 to 7) set. Canonical request content above
  `counterfactual_request_content_bytes` is `413 resource-limit-exceeded`.
- **States.** `state` is `admitted` (the claim committed, no Fork Timeline), `forking` (the Fork
  Timeline exists and the run has not finished), `complete`, `incomplete` (a generation
  committed and the run stopped), `failed` (it stopped before any generation committed) or
  `degraded`, which is reserved: nothing produces it yet. An ensemble's `state` is derived from
  its Forks, and a `complete` ensemble has only `complete` Forks. A Fork, an ensemble and a
  Replay reach `complete`, `incomplete` or `failed` only once the claim's host terminal marker is
  written, after everything else the run records: until then an ensemble is `forking`, though
  its Forks may already have ended, and a Fork or Replay reads as not yet ended. A Replay is
  `admitted`,
  `complete` (a verification record was sealed, whatever its `verification_outcome`), `failed` or
  `degraded`, which is reserved here too. `timeline_id` and `fork_generation` are null until the Fork Timeline and a
  generation exist, and a member stopped after its Fork Timeline exists keeps `timeline_id`.
  `failure` is `{code, retryable}` exactly when a member is `failed` or `incomplete`, and a
  Replay's exactly when it is `failed`. `code` is open within v1; the emitted codes are
  `counterfactual-incomplete`, `dependency-graph-incomplete`, `incompatible-profile`,
  `artifact-missing`, `artifact-untrusted`, `replay-claim-insufficient`, `append-conflict`,
  `input-deleted`, `input-changed` (Replay only), `revoked`, `consent-invalid`, `unauthorized`,
  `temporarily-unavailable` and `internal-safe-failure`. `retryable` says whether a new request
  with a new key may succeed; a terminal resource is never resumed. Failures after the claim
  are written to the resource and are never HTTP problems.
- **Generation and provenance.** A `Fork`, an `Ensemble` and an `EnsembleResult` carry
  `generation` and `provenance` in every state. `generation` is 1 plus the number of the claim's
  members that have ended, each `complete`, `incomplete` or `failed`: a Fork goes from 1 to 2,
  and an ensemble of `n` members from 1 to `n + 1`, one step per ended member. It never goes
  down; after an erasure the read answers `410`. The move from `admitted` to `forking`, a
  committed Tick, the sealing of the ensemble result and the host terminal marker do not change
  an ensemble's `generation`; a Fork's member and a Replay count as ended once the marker is
  written, so a client follows progress through `state` and `recomputed_through_tick`. An
  `EnsembleResult` exists only once every member has ended, so its `generation` is always the
  member count plus 1. `generation` is not `fork_generation`, the committed generation of one
  member's Fork Timeline. `provenance` is `{digest, origin}` with `origin` `host-derived`; its
  digest changes only when a member ends, and an `EnsembleResult` reports the digest of its
  ensemble.
- **Claims.** A complete Fork claims its result's `replay_claim`, "deterministic only under the
  named model, artifacts and ExecutionProfile". An `incomplete` Fork's claim is weakened by the
  engine, a `degraded` resource never claims `exact`, and an ensemble's claim is
  `incompatible-profile` if any Fork's is and otherwise the weakest Fork claim.
- **Replay.** `createReplay` names an export of the acting entity (`export_id`), its current
  manifest digest (`expected_manifest_digest`) and one Timeline with `events` members
  (`timeline_id`); an unknown
  or foreign export, another Timeline or another digest is `404`. The Gateway rebuilds the export
  to check it, under the export build slot: a running build is a retryable `429`, a rebuild past
  its time limit a retryable `504`, and an item that changes during the rebuild a retryable
  `503`. A Timeline without a Replay record is
  `409 artifact-missing`, an export of another release `409 incompatible-profile`, and a record
  weaker than `minimum_replay_claim` `409 replay-claim-insufficient`. If the subject's own erasure
  reaches the Replay before it runs it ends `failed` with `input-deleted`, and if the manifest
  changed for another reason, another owner's erasure included, `input-changed`. A Replay of an
  unsigned human-subject manifest, and one whose inputs the current trust policy revokes, completes
  with `verification_outcome: invalid-manifest` and executes nothing; one whose release was replaced
  completes with `incompatible-profile`. A trust state that can't be read or is not currently valid is a retryable `503` at
  admission, and for an admitted Replay is retried and then ends `temporarily-unavailable`.
- **The Fork Timeline.** `listEvents` and `getProjection` also serve the caller's own
  counterfactual Fork Timeline, after the authority decision, the ownership of the claim
  (`404`), erasure (`403 deleted`) and both stored consents (`403 revoked` or
  `consent-invalid`). No client can append to it.
- **Reads.** The order is: a malformed ID (`400`), the authority decision (`401`, `403`, `429`,
  `503`), the claim (`404`, identical for a missing resource and one of another Principal or
  actor), erasure (`410 deleted`, answered only to the subject and before the consent check),
  then both stored consents (`403 revoked` or `consent-invalid`). The state is derived on every
  read and a read writes nothing.
- **Quotas.** The three create operations share `principal_concurrent_operations` and
  `principal_admissions_per_minute`, one in-flight counter and one per-minute window per
  Principal, separate from the Decision Preview's; reads are never counted. A Principal runs at
  most `principal_running_counterfactuals` members (an ensemble counts its Forks, a running
  Replay counts one); beyond it the answer is a retryable `429`. The store keeps at most
  `counterfactual_requests_per_store` requests, and a Principal's results root holds at most
  `counterfactual_results_per_actor` Events (one per request plus one per member); each is a
  permanent `429 resource-limit-exceeded`. A Principal's `counterfactual-results` root Timeline
  counts against `root_timelines`; a request that cannot open it is a permanent `429`.
  `events_per_timeline` bounds the Events that clients and the host append. A counterfactual Fork
  Timeline is bounded by `horizon_ticks` and the EPF1 budgets instead.

## Society areas

A Fork runs a society of three areas. Each area commits one Event per Tick, about the room's
`society` participant.

| `field` of an Intervention | Area | Event type | `dimension` | Value while its field is not set |
|---|---|---|---|---|
| `signal_a` | A | `society.signal.area_a` | `trust` | 0 |
| `signal_b` | B | `society.signal.area_b` | `opinion` | half of area A's value of the Tick before, 0 at the Fork's first Tick |
| `signal_c` | C | `society.signal.area_c` | `economy` | three quarters of area B's value of the Tick before, 0 at the Fork's first Tick |

- **What a change does.** `set` on a field makes its area's value `value_micro / 1000000` from
  `effective_tick` to the horizon. It replaces the area's reaction for good: there is no unset,
  and only a later `set` changes it. The areas that follow react to it one Tick later.
- **Range.** Any `value_micro` the request allows, negative ones included, is used as it is:
  nothing is clamped or rescaled. A value is a simulated signal without a unit, not a measurement
  or a prediction.
- **What does not change them.** The simulated action, the room's `rules` and
  `initial_conditions`, the Preference and the OptionSpec have no effect on the area values.
- **The Events.** A Fork Timeline lists the factual Events through the cut and then, per Tick, one
  Event of area A, B and C, in that order. An Event holds no Tick number: the n-th group of three
  after the cut is the Fork's n-th Tick, c + n (see *Cut and Ticks*). `seq` skips numbers, because some Events are never listed, so count
  area Events, not `seq`. `payload` is this object, `value` being a JSON number, and `payload_hex`
  is its canonical CBOR:

  ```json
  {"dimension": "trust", "value": 0.25, "subject": null, "object": null}
  ```

  `subject` and `object` are always null.

With `signal_a` set to 250,000 from the Fork's first Tick, the values of areas A, B and C are
(0.25, 0, 0), (0.25, 0.125, 0) and (0.25, 0.125, 0.09375) at its first three Ticks. With -750,000
they are
(-0.75, 0, 0), (-0.75, -0.375, 0) and (-0.75, -0.375, -0.28125).

## Erasure

`POST /v1/me/erasures` (`requestErasure`) and `GET /v1/me/erasures/{erasure_id}` (`getErasure`)
are served by a Gateway composed with the single-host Local erasure authority.
Each needs its own grant, `erasure.request` (resource `erasure`) or `erasure.read` (resource
`erasure.status`), and both are consent-exempt: a revoked consent never refuses them.

- **Subject and scope.** The subject is the Local Principal acting as `x-piglor-actor-entity`.
  Its data is the root Timelines that actor created, which include its Scenario Rooms and the
  factual Timelines of its previews, and their Forks; Events by the actor in
  other Timelines, imported Timelines and host Timelines are out of scope. A request names one
  `scope` class. `private-subject-data` and `consented-shared-data` are destroyed; the other
  three are always retained, and a request for one is `400 erasure-scope-retained`, answered
  after the authority decision. A subject whose closure exceeds `erasure_closure_targets` is
  `400 erasure-scope-too-large`.
  A `private-subject-data` request also deletes the actor's Preference and OptionSpec
  revisions; a tombstone with the subject and the content digest is kept. Revisions committed
  after the receipt of the attempt in which the `gateway-revision` obligation was positive are
  new subject data outside that request.
- **What an erasure leaves.** It does not reach the actor's Events in Timelines the actor did not
  create, the actor's Forks of other subjects' Timelines, imported Timelines, Events by others
  about the actor, or the host's consent and authority records. On a host with resident keys the
  erased person's id also goes into the key file's deletion log, so that putting back an older
  database does not bring the data back. An erasure that deletes a key of the person is written
  to the log with that deletion. Any other is written at the next start of the Gateway that finds
  room for it, and until then putting back an older database does not ask for it again. The id
  stays in the log until 365 days after a confirmed copy of the key file first held the entry,
  longer while the database has not noted that copy, and counted anew after a restore or when the
  host starts again with a new key file.
- **Repeating after an older database.** If the deletion log names an erasure that the database
  put back does not have, every route but `/health` and the two erasure routes answers
  `503 erasure-repeat-required`, after the `Host` and `Origin` check and before the Local
  Principal check, without reading the body or recording anything. The non-loopback listener,
  which has no erasure routes, answers it too, and the Fork-admission socket answers
  `authority-unavailable`. Queued Forks and ensembles wait too: none of them is run or ended
  until the routes reopen. The subject requests the erasure again; the routes reopen without a
  restart once it has run. A request that derives the `erasure_id` of a logged erasure of another
  class is `409 idempotency-conflict`.
- **Admission.** A malformed body, a body whose `impact_acknowledged` is not `true` and a
  missing `Idempotency-Key` are `400 invalid-request` before the decision. The `erasure_id` is
  derived from the Principal, the actor and the key, so the `202` admission receipt's
  `request_id` and `operation_id` are that id, and `idempotency_key_digest` is BLAKE3 of the key
  bytes. `bound_inputs` binds the `policy`, the `trust` bundle and the `mode_profile` digest of
  the submission. An exact retry answers the same receipt bytes, also after a restart, a
  bundle rotation or a mode migration; the same key with another scope is
  `409 idempotency-conflict`. A subject has one active erasure at a time: another request
  while one has not reached its first receipt or has an active attempt is a retryable
  `429 resource-limit-exceeded` without `Retry-After`. Each actor may submit at most
  `floor((4096 - 512) / A)` erasures over the store's life, where `A` is the number of actors
  of the Local Principal (`erasure_store_requests`); the next is `409 erasure-quota-exhausted`,
  which a retry never clears. A Gateway without a Local erasure composition, or whose trust
  admission has expired, answers a non-retryable `503 temporarily-unavailable`.
- **Operator closure.** The operator can close new erasure admissions durably with
  `piglor-gateway erasure-admissions close <sqlite-path>` and reopen them with `open`.
  While they are closed, a fresh request is a non-retryable `503 erasure-admissions-closed` and
  nothing is requested; only reopening clears it. An exact retry of an admitted request still
  answers its receipt, and `getErasure` and the completion of admitted requests continue, also
  across a restart.
- **Projection.** An `Erasure` is answered only to its subject: an unknown id, another
  subject's id, a refused decision (also one past the denial-record bound, which only a refused
  caller reaches) and a Gateway without a Local erasure composition all answer the same
  `404 not-found-or-unavailable`. A saturated store executor is the one
  `429 resource-limit-exceeded` it answers, retryable without `Retry-After`. `state` is the
  lifecycle of the verified ERS1 head, `provenance.digest` the raw ERS1 state digest
  (`host-derived`), and `mode_profile` the binding the erasure was submitted under.
  `generation` is the head's ERS1 ordinal times 2^16 plus the acknowledgements committed in the
  active attempt; every attempt closes with a new ERS1 state, so it never decreases. A Gateway
  with resident keys also answers `deletion_final`: `true` only when the erasure has its first
  receipt and is logged in the key file's deletion log, and every entry of it there is held by a
  confirmed copy of the key file, or by the key file standing in until the first copy is begun. So
  it reads `false` again after a start-again, until the new key file has such a copy. An erasure
  that deleted no key of the person is logged at the next start of the Gateway, and reads `false`
  until then.
  `acknowledgements` counts the frozen obligations and the positive acknowledgements, in total
  and per acknowledgement class (`classes`, an open pattern string). A Local deployment cannot
  prove that no backup survives, and it keeps records without content on the host's own Timelines
  (`host-record`), so a Local erasure ends in `partial-failure` with those classes negative. The
  Event payloads of the subject's own Timelines are encrypted under a key that the erasure
  destroys. Nothing an erasure answer carries names a
  Timeline, Fork, selector, target, owner or bundle content.
- **Redaction generation.** An `Erasure` served by a Local erasure composition always carries
  `redaction_generation`: the number of client-cache redaction generations (ELCG1) the
  store has committed, across every erasure of every subject, `0` before the first. The store
  raises it by one in the same transaction that commits each `client-cache-signal` effect, so it
  never decreases, also across a restart, and never exceeds 2^53-1, the schema's
  JSON-safe `maximum`: a store at that bound refuses the next commit rather than answer a value
  a JSON client cannot represent. The member is optional in the schema, so a v1 client must
  not require it. See *Client cache* for what a client does with it. The value is store-wide,
  not per subject: it discloses to the caller how many client-cache redactions the host has
  committed across every subject. Every caller of `getErasure` on a Local host is an actor of its
  one Local Principal.

- **Encrypted history.** On a host with an SQLite store, every Event of a Timeline that an
  entity owns is stored encrypted under a key of that entity. Clients send and receive clear
  payloads as before. A host without a resident key file answers `409 incompatible-profile` to
  every request that would write such an Event or create such a Timeline. A key that can't be used
  at the moment is `503 temporarily-unavailable`. If the key file and its copy are lost, the
  Timelines written under it answer as erased ones. Neither an erased root Timeline nor a lost one
  counts against `root_timelines`.

## Subject exports

`POST /v1/me/exports` (`createExport`), `GET /v1/me/exports/{export_id}` (`getExport`) and
`GET /v1/me/exports/{export_id}/members/{member_index}` (`getExportMember`) serve the acting
subject's export of its own data. Each has its own grant: `export.create` (resource `export`),
`export.read` (resource `export.status`) and `export.member.read` (resource `export.member`), so a
Principal can hold one without another. Only `export.read` is consent-exempt, so a revoked consent
never refuses the status read. A **Subject Export** is not a Recipient Export: the Gateway never
serves a sealed TRX1 publication, and the `export_id` here is the ID of the claim Event, unrelated
to the TRX1 `export_id`.

- **Consent.** `createExport` is governed by a consent whose grant lists the data category
  `export` with purpose `operation`, whose subject is the acting entity, and which carries
  `export_permitted`. A consent that lists only `timeline`, even with `export_permitted`, leaves
  `export.create` on the root chain and is `403 consent-invalid`; so is a consent without
  `export_permitted` or one whose grantee is the actor but whose subject is another entity. A
  revoked consent is `403 revoked`. Each refusal is recorded as authorization denial evidence.
  `getExportMember` re-checks the consent the export was created under: a consent the store no
  longer holds is `403 consent-invalid` and a revoked one `403 revoked`. Bytes already delivered
  are never retracted.
- **Subject scope.** The data of the subject is the Timelines an erasure would freeze: every
  Timeline, root or Fork, owned by the acting entity, and every Fork descendant of one of them
  whatever its owner, and every Preference and OptionSpec revision of the subject. Room Timelines
  and counterfactual Timelines are no `events` member: every Scenario Room of the actor, each of
  the actor's `counterfactual-results` roots and every counterfactual Fork Timeline. Decision
  Previews, host Timelines, the computed suffixes of counterfactual Forks, the actor's Events in
  other Timelines and Events by others about the actor are also out of scope. An export never discloses a payload byte the served reads
  would not disclose to the same actor: an Event of a subject-controlled type or of another entity
  is a withheld row that keeps only its position, and a Fork descendant of another owner has its
  owner field closed. The two exceptions are in the `ensemble` member below. The wall time of an
  unsigned Event is not exported; a signed Event carries
  the signing context its signature covers. A withheld row has no hash, so the store's chain
  cannot be re-verified across it. An `include` of `revisions` pins every Preference and
  `OptionSpec` revision of the acting subject, erased ones included, in key order: a stored
  revision is an `EXR1` member with its content, whose canonical bytes end with the `blind`, an
  erased one a member that keeps only the
  revision's identity and subject and is `structural-only`, so an export that lists an erased
  revision never claims `exact`. No other subject's revision is listed.
- **Parts.** A Timeline is one or more `events` members, in order, each an `EXE3` record of at
  most `export_member_bytes`; an empty Timeline is one part with no rows. A part also ends before
  the rows it reads would pass 8 MiB or name a 65th produced-under binding. Each row keeps its
  own local sequence, and every part of a Timeline has the same header fields.
- **Counterfactual requests and results.** An `include` of `ensemble` adds one or more members,
  after the revisions, when the actor's `counterfactual-results` root exists: `EXC2` records, the
  parts of that root up to its pinned head. A request content or result record, an ensemble's result
  included, is a disclosed row, also for
  Forks that never ran; an ensemble's result keeps its measured values whatever the grant; every other Event is a withheld row, with reason 1 for a
  subject-controlled type and reason 2 for any other. A disclosed row is a form of the stored
  Event, not its exact bytes: it leaves out every digest over data that stays on the host. It is
  kept whatever the Event's entity, and it holds what the subject wrote, any Intervention target
  text included. It also holds the request digest and the provenance items of a result
  (descriptor hash, parent head and Tick boundary sequences, scheduler seed and Plugin composition
  hash), which the Fork and ensemble reads do not show. These members count against the same
  bounds as the other data members, so the root may need volumes of its own. No complete access
  copy is promised: the computed suffixes are not exported.
- **Series.** An export is one **volume** of a **series**, and a large history takes several.
  Items have one fixed order: the subject's Timelines by ID, parts and rows ascending, then the
  revisions by key, then the counterfactual root by parts. A volume takes the longest run of
  items from its start that stays within `export_members` (its data members at most 1,022, so
  that an `EXP1` member always fits), `export_bytes`, `export_read_bytes` and
  `export_mode_profiles`. Reaching a bound ends the volume and is never a refusal, and neither
  the number of volumes nor the total size of a series is limited. A Timeline is cut between two
  parts only if it does not fit in one volume; otherwise the volume ends before it.
  `createExport` without `continue_from` starts a series; with `continue_from`, the `export_id`
  of a volume whose `series.more` is true, it makes the next volume, with the same `include`. A
  volume has at most one successor, so a series is a chain.
- **Not one moment.** Each volume pins its own items. Everything that existed when volume 1 was
  made is listed in some volume, except a `counterfactual-results` root that was closed before
  the series reached it; its content is included if it is readable when its volume is made, and
  otherwise it is listed without bytes. Newer items may also appear.
- **Admission.** A malformed body, an `external_copy_acknowledged` that is not `true`, an
  `include` outside `events`, `revisions` and `ensemble` and a missing or malformed `Idempotency-Key` are
  `400 invalid-request` before the decision; any `schema_version` number but the integer 1 is
  `400 unsupported-version`. After the decision and the consent check, the same key with another
  request (another `include` or `continue_from`, or a volume 1 request after a later volume, or
  the reverse) is `409 idempotency-conflict` and an exact retry answers the original `202` bytes, also
  after a restart, a mode rotation or an erasure of the subject, without building anything. A
  `continue_from` that names an unknown export or another caller's is
  `404 not-found-or-unavailable`; one with no next volume, or with another `include`, is
  `400 invalid-request`; and another key for a volume that already has a successor is
  `409 idempotency-conflict` (read its `series.next_export_id`). A
  fresh request takes the store-wide single-flight build slot (`export_builds_in_flight`; a
  retryable `429` without `Retry-After` while another build runs, which the status read and the
  member read share) and builds and evaluates every member in short store commands with an
  eight-second deadline and its own byte totals. Other requests are served between them. If an
  item of the export is erased, hidden or restored while it builds, the answer is a retryable
  `503`. A new series is also bounded by
  `exports_per_minute` (a retryable `429` with `Retry-After`) and `exports_per_store` (a permanent
  `429`); a later volume counts against neither. An export holds one volume within
  `export_members`, `export_bytes`, `export_read_bytes` and `export_mode_profiles`, and
  `continue_from` makes the next, so no size is refused. The `202` receipt names the export
  (`request_id` = `operation_id`), and `bound_inputs` are the `cut` (the digest of the pinned
  Timelines and revisions and the volume's start and next positions), the `consent` and the
  `mode_profile`.
- **The Timeline.** The claim is one Event per volume, `export.request.v1` for volume 1 and
  `export.volume.v1` for a later one, on the host Timeline `exports`. It records identities,
  heads and the volume's place in its series, never member bytes or digests, so no new
  erasure obligation exists; members and states are recomputed from store facts on every read.
  The first export of a store publishes a new inventory generation, so every outstanding Event
  cursor then answers `409 append-conflict`. The host Timeline is never reachable by a client
  route and is not in any erasure closure, so an export stays readable after its subject's
  erasure, weakened.
- **Series block.** `Export.series` is `{series_id, volume, next_export_id, more}`: the
  `export_id` of volume 1, the number of this volume from 1, the next volume once it is made
  (else null) and whether items remain.
- **Read.** The `Export` carries the manifest (member 0, class `repro-manifest`) and a
  `members` page of at most `page_items`, each with `index`, `class`, `ref` (its stable
  identity), `media_type`, `digest` and `byte_size` (both null exactly when `state` is
  `evidence-missing`), `state`, `replay_claim` and `optionality`. A member without evidence is
  withheld as `/members/<i>/digest`, `<i>` being its position in the page, and a page stops
  before a 65th withheld entry. The reason is `deleted`, or `unavailable` for an `events` or
  `ensemble` member of a Timeline the store hides for geographic evidence and does not refuse as frozen,
  also when that evidence arrives after the export was created. The export's `replay_claim` is
  the weakest required member's; `state` is `exported`, or `degraded` once a member available at creation is
  `evidence-missing` or `structural-only`. `generation` is the store's redaction generation. An
  unknown export, another subject's and another Principal's answer the same
  `404 not-found-or-unavailable`; a refused decision is `403`, since the decision precedes any
  lookup. A read whose rebuild passes its deadline is a retryable `504`, and one during whose
  rebuild a listed item changes is a retryable `503`.
- **Signature.** Each read signs the manifest it has just built with the host export key and
  answers `manifest_signature`, with `repro_manifest.signature` `signed`; a serve that holds no
  export key answers `unsigned` and no `manifest_signature`.
- **Replay records.** A new volume whose `include` has `events` also gets a last member of class
  `repro-manifest`: an `EXP1` record with one `ReproManifestV1` for each readable Timeline that
  is wholly in the volume (a Timeline cut across volumes has no record), so
  that the records can be checked against the member bytes offline. The results are computed
  once, when the volume is created, and are kept under the subject's person key. The member is
  listed and fetched as any other; once that key is destroyed it holds no records. While the key
  cannot be used for a moment, the status read and the reads of members 0 and `EXP1` are a
  retryable `503`. A Timeline past the replay limits, or with an ancestor that cannot be read, is
  named in the record without a result, and no replay limit refuses an export. A volume has no
  replay records when no `replay-v1` profile is installed, no Timeline wholly in it is readable,
  the subject already holds 4,096 of them or has no person key,
  or an erasure of the subject is in progress.
- **Cursor.** `next_cursor` is `e1.<export_id>.<redaction_generation>.<next_index>`. A cursor of
  another export is `400 invalid-request`, as is one whose `next_index` is at or beyond
  `member_count`; a cursor of an older redaction generation is `409 append-conflict`. Member
  indexes never move, because the cut is pinned, so a cursor goes stale only through erasure;
  member states can still change between pages inside one generation.
- **Members.** `GET .../members/{member_index}` answers `200` with `content-type:
  application/cbor` and the exact bytes; its body is bounded by `export_member_bytes`, not by
  `response_body_bytes`. The `digest` is BLAKE3 of the bytes under the domain
  `PiglorOS.GatewayExportMember.v1` (the manifest under `PiglorOS.GatewayExportManifest.v3`),
  each followed by a zero byte and the bytes. A member without evidence is `403 deleted`, or
  `404 not-found-or-unavailable` when its Timeline is hidden for geographic evidence, as the
  served reads answer that Timeline. A freeze takes precedence and answers `403 deleted`.
- **Offline evaluation.** The manifest lists every data member with the five published inputs of
  the ADR-060 evaluator and its `ref` as the artifact digest. An offline consumer evaluates
  them and matches each evaluated artifact to its row by `ref`, because the evaluator answers
  in its own order. The manifest also carries the volume's `series_id`, number, predecessor and
  start and next positions, so each signature covers the volume's place. One volume is checked
  alone, but a Timeline it cuts need not start at row 1 or end at its head, and in a volume that
  is not a whole series an ancestor whose rows there do not reach the Fork point is *ancestors
  not checked*. A series is checked together: each volume with a trusted key of its signature's
  epoch; each link (the same `series_id`, Principal, actor and `include`, the predecessor's
  `export_id`, numbers from 1 and a start equal to the previous next, with no next on the last
  volume); and the parts of each Timeline joined across volumes without gap or overlap, ancestors
  included. The verdict is complete, complete with members without bytes (which are listed), or
  not complete.
- **Mode profiles.** An exported commit written while the store was unbound, and a revision
  erased before the export, contribute no `produced_under_mode_profiles` entry.
- **Erasure.** An erasure changes no stored record of an export. The next read sees each affected
  member weaker (every `events` or `ensemble` member of a frozen Timeline is `evidence-missing`, an erased revision
  `structural-only`), so the export becomes `degraded`, its claim weakens and its manifest and
  `provenance.digest` change. The export's claim and `getErasure`'s describe different artifacts:
  the erasure's is derived over its own closure, the export's over its members. Member bytes a
  client already received are external copies and cannot be recalled
  (`external_copy_disclosure`).

## Client cache

The rules below define the Gateway's cache behavior and the client behavior required by v1. A
*managed representation* is any response body of a protected loopback operation: a Timeline's
Events, a Session, a consent, a Scenario Room, Preference or OptionSpec
revision, a Decision Preview or its admission receipt, a simulated-action receipt, an erasure
receipt or projection, an export page or member body, a Timeline Projection, and every problem.

1. **The Gateway marks every answer `no-store`.** Every response of every operation, problems
   included, carries `Cache-Control: no-store` (the required `CacheControl` response header of
   `openapi.json`), so no cache may store it. The same router layer also marks the routes
   outside `/v1` (`/`, `/ledger` and `/health`) and every unrouted answer: one rule covers every
   response the Gateway's router produces. A connection-level error that the HTTP server
   writes before any request reaches the router, and a connection the server closes after a
   handler panic, carry no representation and so no header.
2. **A supported client MUST NOT persist a managed representation.** It may hold one in memory
   only for as long as it renders or acts on it. The two exceptions are user-initiated external
   copies written to a user-chosen path after explicit acknowledgement of
   `external_copy_disclosure` (`copies-outside-pigloros-cannot-be-recalled`):
   - a Subject Export the person asked the client to save: its `manifest_signature` as
     `signature.json` and its member bodies as `members/<index>.cbor`; or
   - a preview-scoped `SRB1` Shareable Fork Comparison Report export written after explicit
     redaction-preview confirmation (while preserving rule 3 `redaction_generation` checks in full
     during export).
   RFC 9111 §5.2.2.5 states that `no-store` is
   not a reliable or sufficient mechanism for ensuring privacy: it binds caches, not the
   application that already holds the bytes. This client rule, not the header alone, carries the
   guarantee.
3. **A supported client MUST re-read and drop its copies after an erasure.** Once `getErasure`
   shows the `client-cache-signal` acknowledgement class positive (`acknowledgements.classes`),
   the client drops every local copy of a managed representation, including one held in memory,
   and re-reads what it still needs. A client that sees `redaction_generation` rise above the
   value it last saw does the same. After the redaction generation commits, the managed
   representations report the erasure: the subject's frozen Timeline is `403 deleted`, an
   erased Preference or OptionSpec revision is `410 deleted`, and the erasure's `replay_claim`
   is weakened (for a Local erasure `exact-authoritative-with-redacted-views` or weaker; it
   never strengthens).
4. **Withheld members.** A representation that mixes erased and kept members reports each
   erased member in `availability.withheld` as `{member, reason: "deleted"}`, with
   `availability.state` `partial`, or `unavailable` when nothing is left to show. A `degraded`
   Decision Preview withholds `/recommendation` with reason `deleted` and state `partial`, and
   a Decision Preview whose factual Timeline is erased withholds `/last_action` the same way;
   an export withholds each erased or frozen member as `/members/<i>/digest` the same way, and
   the `events` or `ensemble` members of a Timeline that is hidden for geographic evidence and
   not frozen at the same place with reason `unavailable`;
   every other erased resource is wholly refused as in rule 3, so its `availability` withholds
   nothing.
   A Projection page withholds a value the actor may not act on as `unauthorized`, with the
   same `partial` state.
5. **`Clear-Site-Data` is not sent.** The `Clear-Site-Data` response header (W3C) is a browser
   mechanism and only a precedent for rule 3: the Gateway never sends it, and a client must not
   wait for it.

As an exception to rules 2 and 3, a client may keep, for each thing the person made, its kind, id,
revision, time and mark, also after an erasure; it may also keep the person's own unsettled
requests, which get no exception after an erasure: it drops them with the copies of rule 3. An
`Erasure` carries no time, so a client cannot tell which of its requests came before it: the drop
takes every unsettled request it holds when it reads the signal. A dropped request may have
committed, so repeating the command can do it twice.

The other exception to rules 2 and 3 is a saved export that the person asked for. A client may
write the export's members to files the person names: each member's exact bytes under its
`member_index`, member 0 (the manifest) included. It reads the `Export` first and then the
members, and checks that member 0 hashes to `repro_manifest.digest` (see
[Subject exports](#subject-exports)); if it does not, an erasure came between, and the client
starts again. A saved export that misses a member listed with a `digest` is incomplete. A saved
series is one such folder or archive per volume; the client may make the next volume with
`continue_from` and go on later from the last one made, and it treats a `429`, `503` or `504` as
"try again". A saved series that misses a volume is incomplete. A saved
export is one of the external copies that `external_copy_disclosure` names, and an erasure can't
recall it.

## Problems

Every failure body has `type` (`urn:pigloros:gateway:v1:problem:<code>`), `title`, `status`,
`detail`, `instance`, `code`, `schema_id` (`urn:pigloros:gateway:v1:schema:problem`) and
`retryable`. Branch on `code`, never on `detail`: its wording is not part of the contract.
`instance` is the matched route template (for example `/v1/timelines/{timeline_id}/events`), so
it never echoes an identifier; a request no route matches carries its request path. A protected
lookup answers `not-found-or-unavailable` and never reveals whether the resource exists.
`retryable: true` means an identical retry may succeed. The registry is open: a client handles a
`code` it does not know by its HTTP status and `retryable` and never fails on it (rule 5). A
`503` is not always transient: `erasure-admissions-closed` stays until the operator reopens
erasure admissions, and `erasure-repeat-required` until the erasure that the host has to repeat
has run (see *Erasure*), so neither is retryable.

Not every registered code is the `code` of an HTTP answer. `artifact-missing`,
`artifact-untrusted` and `dependency-graph-incomplete` reach a client only as the `failure.code`
of a Fork or an ensemble member (see the `fork-failed-artifact-missing`,
`fork-failed-artifact-untrusted` and `ensemble-dependency-graph-incomplete` examples) or of a
Replay. The `evidence-mixed-fork-generation` and `erasure-repeat-required` examples show
those two problems.

Every route of the loopback listener, unrouted paths included, first checks what the request
addresses. Its `Host` must be `localhost`, `127.0.0.1`, `[::1]` or a name the operator listed with
`piglor-gateway serve --allowed-host <name>`; the port is not compared, because a container may map
it. A request target in absolute form names a host too, which must pass the same list. A request
with an `Origin` passes only when the Origin's host passes the same list, and a client that sends
none, such as a command line tool, is served. Otherwise the answer is `403 origin-refused`, before
the body is read and before anything is recorded. This stops a web page whose name is re-pointed at
a loopback address, not a program on the same computer. The non-loopback listener checks neither.

Protected loopback routes use the host's Local Principal: loopback reachability is the trust
boundary, and the protected API has no separate credential scheme. There is no access token and no
login: the Gateway reads no `Authorization` header except the OwnTracks bridge's, so a client asks
for no token and sends none. A request names the entity it acts as in the optional
`x-piglor-actor-entity` header, which the Principal's grant must cover; a Society Signal's
`entity_id` must be that entity. `submitAction` and `submitSimulatedAction` are the exception: they
act as the body's `entity_id` and do not read the header. `/health`, `/`, `/ledger`, and `GET /v1/ledger`
are public. When configured, `POST /v1/bridges/owntracks` uses its paired Basic authentication
credential instead of the Local Principal. A missing credential, or one that matches no active
pairing, is `401 unauthenticated`. A location the pairing or its consent does not permit, or about
anyone but the Timeline's owner, is `403 unauthorized`; only that owner is told `403 deleted` when
the Timeline is frozen for erasure. Neither records anything. A non-loopback listener exposes only
the public Prediction Ledger routes. A host without a provisioned Local Principal answers every protected operation
`401 unauthenticated` before reading its body, and so does a request without a valid actor. A
denied createPrediction is `403 unauthorized` or `403 revoked`, like a write while Ledger writes
are disabled. An authority decision precedes any protected
lookup, so a caller without a read grant receives the same answer for an unknown Timeline as for
an existing one. A missing Principal, or
authentication evidence outside its validity window, is `401 unauthenticated`; a missing grant
or capability is `403 unauthorized`; a grant, a delegation parent or consent that was revoked at
the evaluation or commit fence, or expired, is `403 revoked`; absent or unbound consent is
`403 consent-invalid`; a host that cannot vouch for its revocation state, or cannot durably
record the denial, is `503 temporarily-unavailable` (retryable). Every answered denial is
committed as a payload-free record in the host's authority store before it is answered. Denial
records are bounded per Principal (`principal_denial_records_per_minute`; with the single Local
Principal this is effectively host-wide) and per host (`denial_records_per_minute`) in a fixed
one-minute window that resets on restart, so a burst across a window boundary can reach twice the
bound. A denial over either bound is `429 resource-limit-exceeded` (retryable, with
`Retry-After` until the window closes): it gets no record of its own and is not answered as a
denial, but each bound's suppressed denials are counted in one durable marker per window. A
marker's count is an upper bound: a count whose write had an unknown outcome is re-emitted, so
it may be counted twice but never zero times. The
store keeps at most `authority_denial_records` records and never prunes them; when it is full,
a denial is `503 temporarily-unavailable` instead.

## Idempotency

A mutation that is retry-safe carries an `Idempotency-Key` header of 1 to 128 visible ASCII
characters (schema `idempotency-key`); every Draft mutation requires one, and of the served
routes `POST /v1/scenario-rooms`, `POST /v1/scenario-rooms/{room_id}/revisions`,
`POST /v1/preferences`, `POST /v1/option-specs`, `POST /v1/timelines/{timeline_id}/actions`, `POST /v1/me/consent-revocations`,
`POST /v1/me/erasures`, `POST /v1/me/exports`, `POST /v1/decision-previews`,
`POST /v1/decision-previews/{preview_id}/actions`,
`POST /v1/decision-previews/{preview_id}/forks`,
`POST /v1/decision-previews/{preview_id}/ensembles` and `POST /v1/replays` do. A
consent revocation is monotonic: revoking a revoked consent returns its original revocation
(`200`) whatever its key, and the revocation Event records the key (with the Principal and the
acting entity), so reusing it for another consent is `409 idempotency-conflict`, also after a
restart. Without it the request is
`400 invalid-request`. Repeating the key with the same request returns the original result
(`200` with the original committed Event for an action) without re-running approval; reusing
it with a different request is `409 idempotency-conflict`. For `submitSimulatedAction` an exact
retry returns the original committed Event (the same `event_id` and `seq`; `next_cursor` is
regenerated) within seven days of its commit (`action_idempotency_window`); afterwards the same
request is a fresh attempt, which a required `observed_seq` makes `409 append-conflict`. A
rejected action is never retried by the Gateway. A `202` answer is an admission receipt: it never claims that an Event committed.
Only an Event with a Timeline sequence is a commit receipt.

**Retrying a keyed request.** `200`, `201` and `202` settle it. A `4xx` answer to the first send
of a key means that send committed nothing, with one exception: a `submitSimulatedAction` that the
approver or the commit refuses, after the Timeline ceilings check, commits no action but keeps the
empty factual Timeline it created, which counts against those ceilings (see **The factual
Timeline**). A `5xx`, or no answer, leaves it open: send the same key and body again. Every keyed operation records the key with its effect, or claims it first and
lets a retry finish, so the retry returns the first result or finishes the request and never does
it twice, within the key's lifetime. This holds after a `500` on every keyed operation. A retry
can also be refused before the key is looked up (`401`, `403`, `404`, `429`, `503`, `504`), and a
resource erased since the first send answers `403 deleted` or `410 deleted`: none of these shows
that the first send committed nothing. So once an answer was lost, only a `200`, `201` or `202`
settles the request; no error answer to a later send proves that the first one committed nothing.

**A permanent error on an unsettled request.** A `500` carries `retryable: false`. That does not
settle an unsettled request or show that nothing committed, so the client may still send the same
key and body again, as above. When an unsettled keyed request keeps getting a permanent error
(`retryable: false`), the client tells the person that the outcome is unknown, and stops tracking
the request only when the person says so. The erasure drop rule of [Client cache](#client-cache)
is unchanged, and so is the limit under **Key lifetime** on resending `submitAction`.

**Key lifetime.** The keys of `submitAction` and `submitSimulatedAction` are kept for seven days
from the commit (`action_idempotency_window`); the other keyed operations set no expiry and keep
each key with the record it made, for the life of the store. After
seven days the same key and body of `submitAction`, which carries no `observed_seq`, is a new
submission and can commit a second Event, so a client must not resend it then.
`submitSimulatedAction` answers `409 append-conflict` then, although the first send committed.

## Polling and cursors

`GET /v1/timelines/{timeline_id}/events` returns one page in ascending Timeline Order:

- `from_seq` (inclusive, default `0`) starts a fresh read; `limit` is 1 to 100 (default 100).
- `next_from_seq` is null only when the Timeline is exhausted; otherwise it is the sequence of the
  first omitted Event.
- `next_cursor` (schema `event-cursor`) is an opaque continuation bound to the Timeline and to
  the host's erasure inventory generation; it is null when the host binds no generation. Pass it
  back unchanged as `?cursor=`; `cursor` and `from_seq` are mutually exclusive.
- A cursor of an older generation is `409 append-conflict`: restart from a fresh `from_seq`.
- `GET /v1/me/exports/{export_id}` pages by an `e1.` cursor bound to the export and the redaction
  generation, with its own rules (see *Subject exports*).
- A page is at most 1 MiB and may hold fewer than `limit` Events. Continue until
  `next_from_seq` is null.
- Some Events are never listed, so a page may skip sequence numbers: among them are the
  checkpoint Events (`counterfactual.checkpoint`) of a counterfactual Fork.

`GET /v1/timelines/{timeline_id}/projection` pages by entity: its `next_cursor` (schema
`PageCursor`, `p1.<timeline_id>.<at_seq>.<last_entity_id>`) is null only on the last page, is
passed back unchanged as `?cursor=`, and continues the cut it names. A cursor of another
Timeline, or one whose cut differs from `at_seq`, is `400 invalid-request`; a cursor never
becomes stale, because the cut is a committed prefix.

## Compatibility and version negotiation

The rules below are normative (MUST) for the Gateway and for every client of v1. The compatibility
window is enforced by the Gateway contract checks in CI.

1. **Major in the path.** The API major is the first path segment (`/v1/...`). A request under
   any other major (`/v2/...`, `/v01/...`) is `400 unsupported-version` with the request path as
   `instance`; it is never served by a fallback. Any other path no route serves is
   `404 not-found-or-unavailable`. A client falls back to another major only after this explicit
   answer, and discloses the version it uses.
2. **Unknown required versions fail closed.** A request that names a schema or Event version the
   Gateway does not support (for example `event_type: "world.action.v2"` or
   `descriptor.schema_version: 2`) is `400 unsupported-version`, with no upcast and no fallback.
3. **Incompatible profiles fail closed.** A request that binds an execution or conformance
   profile the deployment cannot serve is `409 incompatible-profile`; a Local deployment never
   reports or serves an Air-Gapped profile. The servable sets are Local {`replay-v1`,
   `deterministic-local-v1`, `live-local-v1`} and Air-Gapped {`replay-v1`,
   `deterministic-air-gapped-v1`, `live-air-gapped-v1`}. They are a server invariant, not a
   schema rule: an `installed` `execution_profile.profile_id` is
   always in the servable set of the resource's `mode_profile.mode`, while the schema keeps the
   identifier open so a later family stays within v1. A profile in the set is served only once
   its EPF1 is installed; a Decision Preview also needs an active live registration and is never
   served under `replay-v1`, and a Fork or ensemble needs that registration and a composed World
   catalogue. The release composition registers the live Gateway action
   entry and the society area Plugins and installs a World composition only when it was started
   with `--allow-positive-registration` over an installed live profile. Otherwise fresh Decision
   Preview requests return `409 incompatible-profile` in both modes, as does a simulated action
   that finds no preview or no receipt, and a fresh Fork or ensemble request on a Gateway with a
   Local erasure composition. An action is
   admitted under the Gateway's live profile, which its request does not name: on a Gateway that
   registered, a fresh `submitAction` or `submitSimulatedAction` is `409 incompatible-profile` while
   the current trust policy refuses that profile, and an exact retry of an accepted action still
   answers its stored result.
4. **Unknown members are handled as each schema declares.** An open request object (no
   `additionalProperties: false`) ignores unknown members; a closed one rejects them. A
   schema-less value such as `EventView.payload` is preserved verbatim. Response schemas are
   closed so that the contract detects drift, but a client MUST ignore unknown response members:
   a later v1 revision may add optional ones.
5. **Additive changes only within v1.** Within v1 a change may add an optional member, an
   optional parameter, a response, a response header or an operation, or accept more request
   values, and may append a problem type to `problem-types.json` (a new `Problem` `code`). The
   problem registry is open: a client MUST handle a `code` it does not know by its HTTP status
   and `retryable`, never fail on it, and MUST NOT assume the registry it was built against is
   complete. A registered `code` is never removed or renamed, its `type` and `title` never
   change and none of its statuses is withdrawn within v1. Every other response enumeration is
   closed. Removing a member, parameter, response, response header, security scheme or
   operation, making a member, parameter or response header required in a request (or no longer
   guaranteed in a response), narrowing what a request accepts, widening what a response
   returns (a type, an enumeration value other than a new problem `code`, or a bound), moving a
   served limit against its direction, or changing a schema `$id`, its declared unknown-member
   handling or any other keyword requires a new major that runs in parallel, with an explicit
   migration and retirement decision. The comparison is deliberately conservative:
   `oneOf`/`anyOf`/`allOf`/`prefixItems` keep their shape and `pattern`, `format` and `default`
   stay identical even where a change would be harmless.
6. **Compatibility window.** Served operations stay supported for the v1 compatibility window,
   and every example under `compatibility/examples/` stays valid for that window, including
   fail-closed examples. Draft operations join the window when they are registered by the Gateway
   router.

`scripts/check_gateway_contract.py` enforces rules 1, 4 (the declaration), 5 and 6: it compares
the contract with a frozen compatibility snapshot (requests must keep accepting what they
accepted, responses must keep guaranteeing what they guaranteed, a schema reached from both keeps
its constraints exactly, and new codes are only appended to the `Problem` `code` enumeration) and
validates the frozen examples, so a breaking change to a v1 schema fails CI. CI runs it in
append-only mode against `origin/main`, which also fails when compatibility data is lost or changed
since the merge base: a pull request cannot loosen the compatibility boundary together with the
contract. `servers` and `info.version` are not frozen: a client must not hard-code the server
URL, and the description's revision label is not part of the wire contract. The golden examples
`unsupported-version-api-major`, `not-found-unrouted-path`, `unknown-required-schema-event-type`,
`unsupported-version-legacy-event-type`, `scenario-room-unsupported-schema-version`,
`decision-preview-incompatible-profile`, `decision-preview-profile-not-installed`,
`replay-incompatible-profile`, `preference-unsupported-schema-version`,
`simulated-action-incompatible-profile`, `simulated-action-unsupported-version`,
`action-live-profile-refused`, `simulated-action-live-profile-refused` and
`compatible-unknown-optional-member-ignored` are the negotiation and unknown-member cases.

## Changing the contract

- Run `python3 scripts/check_gateway_contract.py` and
  `python3 scripts/test_check_gateway_contract.py` with the hash-pinned `jsonschema` of
  `requirements-pinned-dependencies.txt`.
- When a Draft operation becomes served, or the contract gains an optional member, parameter,
  response or header for a served operation, run
  `python3 scripts/check_gateway_contract.py --freeze`. It first checks the contract against the
  existing baseline, then appends the newly served operations, the optional additions to frozen
  ones, the components and security schemes they reach, the served limits, any new problem type
  (to the frozen registry and the frozen `Problem` `code` enumeration) and the golden examples
  of served operations. It never rewrites a frozen keyword, and the append-only check accepts
  exactly those additions. Do not edit `compatibility/` by hand.
- `--freeze` refuses to serve a Fork or ensemble operation while their Draft schemas lack
  `tier`, `counterfactual_claim`, `people_after_cut`, the ensemble item members, `conditions` or
  `measures`, and refuses a served `getEnsemble` without a served `getEnsembleResult`.
- Parameters are declared on each operation (not on the path item), each with a `schema`.
- A golden example is `{name, operation_id, request, request_valid, response}`. An example of a
  request no route serves has a null `operation_id` and names its `method` and query-free
  `target`. Its `response` has a `status` and a `body`, and may state its `headers`: an example
  that states them states every required header of the response it answers (case-insensitive
  names, values of the declared schema) and no undeclared one; an example without `headers`
  asserts none, so a header added within v1 leaves every frozen example valid. The
  `client-cache-*` examples show `Cache-Control: no-store`.
