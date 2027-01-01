# pos-gateway-conformance-adapter

The EAI1/EAO1 `public-gateway-protocol` subject adapter for the Gateway client conformance
profile `pigloros.w8.gateway-client-seam` (provider
`pigloros.fixture.gateway-client-conformance@3.0.0`).

Results are Local-relaxation engineering evidence, not hosted conformance. The adapter exercises
the cases in the checked-in profile fixtures. It does not claim conformance for Gateway operations
that those cases do not cover. The wire contract is documented in
[`contracts/gateway/v1`](../../contracts/gateway/v1/README.md).

## What it does

`pos-gateway-conformance-adapter` reads one EAI1 attempt from standard input, runs the HTTP
exchanges of its payload and writes one EAO1 observation to standard output. On a wire fault, or
when the schema member is not the pinned provider 3.0.0 digest, it writes nothing and exits with a
non-zero code. It runs the attempts of claim layer `gateway-client-conformance` in the Local and
Air-Gapped modes; any other claim layer or mode is `Unavailable`.

- Library: `pos_gateway_conformance_adapter`. `run(reader, writer)` is the whole adapter; the
  binary only wires the process's standard streams to it. `executor_declaration` is its exact
  `FixtureExecutorV1`.
- Every sub-case runs on a fresh in-process Gateway over a verified empty in-memory erasure host.
  Its exchanges are raw HTTP requests through the Gateway's public `router` (loopback) and
  `spectator_router` (the non-loopback public listener), with no socket, so Local and Air-Gapped
  are the same execution.
- The `authorized` and `authorized-air-gapped` compositions use the production serve
  composition: a fresh SQLite store is bound to the Local or the Air-Gapped execution
  mode, a fixture Local Principal document, which lets one actor create Timelines, read
  their Events and read its own Session and grants no action, signal or network
  capability, is provisioned into it, and the production `local_gateway` composition serves it
and requires it for every protected operation. No production authority is sourced from the
fixture document. The `authorized-consented` composition also grants
  `consent.revoke` and `export.create` and binds one consent, provisioned through the production
  `provision_on_host` path, that governs Timeline creation and export creation and permits no
  export; an exchange that captures `consent` fills the `{consent}`
  slot of later request bodies with the first `consent_ref` its Session lists. The
  `authorized-rooms` composition may create, derive and read Scenario Rooms, create and
  read Decision Previews and revoke its consent, records the
  fixture governance record and binds one export-permitted consent; an exchange that captures
  `room` fills the `{room}` slot of later paths with the room `id`. It also holds the three
  export operations; an exchange that captures `export` fills the `{export}` slot of later
  paths with the receipt's `request_id`. It also holds the Preference, OptionSpec and preview
  evidence operations. The subject holds no person keys, so no Preference or OptionSpec is
  stored. It also holds the Fork and Ensemble operations, but
  the subject runs no counterfactual composition, so its fixtures send only requests the
  Gateway refuses before that composition is consulted, and reads of unknown resources.
- The `authorized-erasure` compositions grant only `erasure.request` and
  `erasure.read`. Three of them serve the Local erasure authority: a fixture deployment trust
  state, a bundle the production `provision_local_erasure` builds and a fixture
  `erasure-bundle/` root signs, and a fixture role-2 signer, composed by the Gateway's own
  `serve --require-local-erasure` loader from a protected credential directory. No driver runs.
  `authorized-erasure-held` admits one erasure of the fixture actor before serving,
  `authorized-erasure-expired` signs a bundle that expired at Unix second 1, and
  `authorized-erasure-closed` serves the closed authority. An exchange that captures `erasure`
  fills the `{erasure}` slot of later paths with the receipt's `request_id`.
- The `authorized-keyed` composition sets a host up with resident keys, fixture execution
  profiles, Local erasure and an export key, and serves it with the Fork worker running. Its
  captures fill the Preference, OptionSpec, preview, profile digest, factual Timeline, Fork,
  Ensemble, export, export manifest digest and Replay slots and the Fork and member Timeline
  slots, an exchange may name its own idempotency `key`, and a
  `GET` with `until` is sent again until it holds or its sub-case is 80 seconds old. It uses
  the `test-support` seams of `piglor-gateway`, so the key file never leaves the sub-case's
  directory.
- No subject export member read is a `200` case: its CBOR body is not JSON.
- An expected body of `{"selected": {<JSON pointer>: <value>}}` compares only the members it
  names, for an answer that holds digests of run-local bytes, such as a Replay's. One that
  names no member matches nothing.
- Observations are normalized as the profile text states: a value equal to the captured
  consent, room, erasure or export becomes `{consent}`, `{room}`, `{erasure}` or `{export}`, and
  ULID `id`,
  `consent_ref`, `timeline_id`, `event_id`, `request_id`, `operation_id` and `operation_url`
  members, cursors, error messages, a room's correlation ID and descriptor hash, a room
  revision's, an erasure's or an export's provenance digest, an export's manifest and member
  digests and references and an admission receipt's `trust`, `cut` and `consent` inputs become
  placeholders.
- Usage: one execution step per sent exchange, the response bytes as output bytes, one Event per
  `201` signal, action or consent revocation response and two per `201` room creation or
  derivation response (its request claim and revision); the other counters are 0.

## Fixtures and tests

`scripts/generate_gateway_conformance_fixtures.py` writes the fixtures, the oracles, the executed
evidence-status records and `src/subject/schema_digests.rs`, and verifies them with `--check`.
`tests/adapter_public.rs` builds the attempts from the checked-in files and drives the library and
the binary through the pos-reference EAI1/EAO1 codec in both modes. `tests/provider_dispatch_public.rs`
runs every family through the evaluator's exact-identity dispatch in the Local and
Air-Gapped ExecutionProfile runs and requires the flipped records.
