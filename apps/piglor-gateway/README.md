# piglor-gateway

The local HTTP Gateway exposes PiglorOS's versioned API. Its language-neutral contract is
[Gateway v1](../../contracts/gateway/v1/README.md): an
OpenAPI 3.1.1 description, JSON Schema 2020-12 schemas, an RFC 9457 problem registry, golden
examples, and a frozen compatibility baseline. A client needs only that contract, never this
crate's Rust source.

It serves Timeline creation, Event polling, authenticated
`world.action.v1` proposals, Society Signals, the public Prediction Ledger and the Principal's own
`GET /v1/session` (see [Session](#session)). Protected loopback routes require the host-pinned
Local Principal (see [Local Principal](#local-principal)): `GatewayAuthenticationAdapter`
implementations establish minimized `AuthenticatedPrincipalResultV1` evidence, and
`GatewayAuthorization` evaluates the pinned Principal, consent, capability, delegation, expiry
and revocation state. A host without a provisioned Local Principal answers every protected
operation `401 unauthenticated`. Scenario Rooms, Preferences, OptionSpecs, Decision Previews,
consent revocation, and erasure are served. Fresh creation needs an installed execution profile
with an active live registration, which `serve` attempts only with
[`--allow-positive-registration`](#positive-registration); the shipped units do not pass it. Without
it a fresh `createDecisionPreview` and an authorized, well-formed `submitSimulatedAction` that finds no preview or no receipt return
`409 incompatible-profile`, while exact retries and reads of existing previews remain available.
When configured, the loopback router also registers
the OwnTracks ingress route, which uses its paired enrollment credential instead of the Local
Principal. The Gateway v1 contract labels each operation as served or draft. The non-loopback
listener exposes the spectator surface: `GET /`, `/health`, `/ledger` and `/v1/ledger`.

## Run

```bash
# Memory store (default loopback): unprovisioned, so protected routes answer 401
cargo run -p piglor-gateway --locked -- serve --profile gateway-mode-local-v1

# SQLite persistence, with the Local Principal provisioned in the database
cargo run -p piglor-gateway --locked -- \
  serve --profile gateway-mode-local-v1 127.0.0.1:8080 /tmp/piglor-gw.db
```

To run it as a system service, see [Installing on a host](#installing-on-a-host).

### Host and Origin

The loopback listener answers a request only when its `Host` is `localhost`, `127.0.0.1`, `[::1]`
or a name you listed. The host of an absolute-form request target and, when the request carries an
`Origin`, that Origin's host must be one of them too. The port is not compared. Anything else is `403 origin-refused` before the body is read, so a web page
whose name is re-pointed at this computer cannot call the Gateway. A program on the same computer
is not stopped. To list a name, for example the one a reverse proxy or a container network forwards,
repeat `--allowed-host`:

```bash
piglor-gateway serve --profile gateway-mode-local-v1 \
  --allowed-host town.lan --allowed-host '[fd00::1]' 127.0.0.1:8080 /tmp/piglor-gw.db
```

A name is a host without a scheme or port: ASCII letters, digits, `-`, `.` and `_`, not starting
with `-`, or an IPv6 address in brackets, which matches any spelling of the same address. Binding
another loopback address, such as `127.0.0.2`, also needs that address listed. The non-loopback (spectator)
listener does not check these headers.

### Execution mode

`serve` requires `--profile`, the Gateway execution-mode profile the process and its store serve
under: `gateway-mode-local-v1` or `gateway-mode-air-gapped-v1`. The binary is the same
for both modes. The profiles are release-compiled from the public declaration
[`execution-mode-profiles.json`](../../contracts/gateway/v1/execution-mode-profiles.json) and are
composition-verified: they are not installed EPF1 profiles and claim no reproducibility.

- **Network features need an operator grant.** Repeat `--network-grant <owntracks|public-read-only>`
  for each one. A non-loopback (spectator) bind needs `public-read-only`; `--owntracks-owner-key`
  needs `owntracks` and a loopback bind. Loopback ingress and the Fork-admission socket are not
  network. Air-Gapped accepts no grant, so it refuses OwnTracks, a non-loopback bind and any
  network `LEDGER_SOURCE`; `LEDGER_SOURCE` must always be a local path. Each refusal happens before
  the store, the ledger or a listener opens.
- **Air-Gapped serves only without a network path.** Before the store, ledger or
  listeners open, `air-gapped-no-route` reads this process's `/proc/self` facts and refuses unless
  its network namespace holds only `lo` (plus the kernel's fallback tunnel devices, without
  addresses, routes or multicast memberships), it holds none of `CAP_NET_ADMIN`, `CAP_NET_RAW` and
  `CAP_SYS_ADMIN` (nor keeps them in its bounding set without `NoNewPrivs`), and a seccomp filter
  is installed. A missing or unparsable fact refuses (a kernel without `/proc/net/igmp` included);
  with IPv6 disabled the IPv6 files count as empty. Run it in a dedicated namespace, for example a
  unit with `PrivateNetwork=yes`, `NoNewPrivileges=yes`, an empty `CapabilityBoundingSet=` and
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`; HTTP clients join that namespace
  (`JoinsNamespaceOf=`). The shipped
  [Air-Gapped unit](../../deploy/systemd/air-gapped/piglor-gateway.service) is such a unit; see
  [Reaching an Air-Gapped Gateway](#reaching-an-air-gapped-gateway). The tests run in the
  equivalent `scripts/air-gapped-namespace.sh` shape.
- **Air-Gapped serves only with its bundle closure.** `serve` requires
  `--bundle <folder>`, which Local refuses, and checks the folder after the network path and before
  the store lock and the store (`bundle-closure-verified`). `manifest.json` in it lists every other
  file by path, size and BLAKE3. A missing, extra or changed file, a folder without a listed file, a
  link, a file with a second hard link or a special file refuses the start, naming the file.
  `piglor-gateway verify-bundle <folder>` runs the same check with no store and no network, on any
  Linux host, and prints the closure digest (BLAKE3 of `manifest.json`) and `bundle_version`. The
  check trusts the folder's own manifest: compare the printed digest with the one your release
  states. See [Release bundle](#release-bundle).
- **The store records its mode.** The first `serve` of an empty SQLite store binds it to the
  profile. A later `serve` must name the same profile; a populated store that no `serve` bound is
  refused (recreate development stores). Only `migrate-mode` changes the mode, while no other
  process uses the store:

  ```bash
  piglor-gateway migrate-mode /tmp/piglor-gw.db \
    --from gateway-mode-local-v1 --to gateway-mode-air-gapped-v1
  ```

  An installed owner store (served with `--owner-store`) needs the owner-store form, which only
  `test-support` builds on Linux have. It is selected by the flag alone, takes the store's in-child
  mode lock exclusively and no consent lease, and needs an absolute path:

  ```bash
  piglor-gateway migrate-mode --owner-store /var/lib/pigloros/gateway.db \
    --from gateway-mode-local-v1 --to gateway-mode-air-gapped-v1
  ```

  Air-Gapped mode has no network, so it refuses a Local Principal that holds the network
  capability `gateway.network.v1`: `provision-local-principal` refuses such a document on an
  Air-Gapped store, `serve` refuses to compose over one, and `migrate-mode` to Air-Gapped refuses a
  store whose Principal holds it, leaving the binding unchanged. A store holds one Principal and
  rotation is not supported, so keep the Local mode, or provision a new store whose Principal
  omits the capability.

- **One lock per store.** `serve`, `owntracks status` and the offline writers
  (`owntracks pair|rotate|revoke`, `provision-local-fork-authority`, `provision-local-principal`,
  `provision-world-bodies`, `provision-local-erasure`) hold a shared non-blocking lock on
  `<sqlite-path>.gateway-mode.lock`; `migrate-mode`, `erasure-admissions close|open` and, in `test-support` builds only,
  `install-owner-store <sqlite-path>` (which installs the owner coordination child of an existing
  WAL store and never creates the main file) hold it exclusively. `install-owner-store` runs only
  with the credential directory of its own unit,
  `/run/credentials/piglor-gateway-owner-store-install.service`. Offline writers need a
  store a first `serve` has bound, and never bind one. An Air-Gapped store refuses `owntracks pair`
  and `rotate`. Only Gateway processes write a bound store; other hosts, such as `pos-experiment`,
  are refused.
- **Stopping `serve`.** `SIGINT`, or on Unix `SIGTERM` (which `systemctl stop` sends), stops the
  listener and then closes the store.
- **A stale process stops.** A write by a process whose binding a migration replaced commits
  nothing, answers `503` `temporarily-unavailable`, and the process exits nonzero. A read that
  finds the store changed underneath it answers the same way, so a stale process can also stop
  on a `GET`. A Fork-admission listener request answers FARL1 code 8 and stops the process the
  same way.

### Dependency segment rollover

A Timeline records what each Tick depended on in segments of a fixed bound. The store closes a
full segment and opens the next one with the next Tick. This is on by default. To switch it off,
for example while looking into a fault, pass `--no-segment-rollover`:

```bash
piglor-gateway serve --profile gateway-mode-local-v1 \
  --no-segment-rollover 127.0.0.1:8080 /tmp/piglor-gw.db
```

With it off, a Timeline whose open segment is full refuses every later Tick and action with
`507` `resource-limit-exceeded`. Segments already closed stay as they are, and serving without
the option again lets the Timeline go on.

## Local Principal

Loopback reachability is the Local trust boundary and one host-pinned Local Principal acts behind
it; there is no credential scheme on the v1 routes. A protected request
names the entity it acts as in the `x-piglor-actor-entity` header, and the Principal's grant must
cover that entity and the operation. The Principal is provisioned once, explicitly, by the one-shot
[systemd unit](../../deploy/systemd/piglor-gateway-local-principal-provision.service) while the
Gateway is stopped; nothing is provisioned implicitly. Its credential
`pigloros.local-principal` is a TOML document, and a document with [consents](#consents) needs more
credentials in a later run:

```toml
principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
trust_domain = "local"
actor_entity_ids = ["01JC0GATEWAYQ0CA1ACT0R0000"]
operations = ["session.read", "timeline.create", "timeline.events.read", "timeline.signals.append"]
```

The grantable operations are `consent.revoke`, `session.read`, `timeline.create`,
`timeline.events.read`, `timeline.projection.read`, `timeline.signals.append`,
`ledger.predictions.create`,
`world.action.v1.submit`, `preference.create`, `preference.read`, `option-spec.create`,
`option-spec.read`, `scenario-room.create`, `scenario-room.derive`, `scenario-room.read`,
`decision-preview.create`, `decision-preview.read`, `preview-evidence.read`, `export.create`,
`export.read`,
`export.member.read`, `erasure.request`, `erasure.read`, `fork.create`, `fork.read`,
`ensemble.create`, `ensemble.read`, `ensemble.result.read`, `replay.create` and `replay.read`
(the two Replay operations are served on Linux, and a fresh `createReplay` needs an installed
[`replay-v1` profile](#installed-execution-profiles), else `409 incompatible-profile`), plus
the Principal network capability `gateway.network.v1`, which authorizes no operation in v1
and only makes the Session report `network: capability-granted` in Local mode.

A Principal's operations can't be changed later: a store holds one Principal, and provisioning a
different document is refused. List every operation you will need before you provision.

Encrypt the document like the Fork-admission credentials and provision:

```bash
systemd-creds encrypt --name=pigloros.local-principal \
  --with-key=host+tpm2 --tpm2-pcrs= local-principal.toml pigloros.local-principal.cred
install -o root -g root -m 0600 pigloros.local-principal.cred \
  /etc/credstore.encrypted/pigloros.local-principal.cred
systemctl start piglor-gateway-local-principal-provision.service
```

Provisioning records one root capability grant in the database's authority records; the authority
registry snapshot and the Principal's evidence are derived from that record. An exact retry is
unchanged. `serve` only reads the record: before each protected decision it compares the record
with the authority it holds and, when another writer recorded a revocation of a Principal without
consents, rebuilds the authority from the record, so the next request is answered `403 revoked`.
A Principal with consents is read through the consent Timeline, which the serving host owns: once
another process records anything to the store, the host's protected reads and writes fail closed,
and once that includes a revocation, every decision its grants cover fails closed as
`503 temporarily-unavailable` (retryable) until the host restarts, and the restarted host sees it
(see [SQLite and host ownership](#sqlite-and-host-ownership)). A signal's `entity_id`
must be the request's actor; any other entity is a recorded `403 unauthorized`. An unprovisioned
host answers every protected route `401` before reading the request body.

### Consents

The document may also bind consents with a `[consent]` table: the subject who
consents and the actor the consents grant (both listed actors, shared by every consent), and one
`[[consent.grants]]` entry per consent, naming the purpose it covers and its data
categories (operation resources):

```toml
operations = ["consent.revoke", "session.read", "timeline.create", "timeline.events.read"]

[consent]
subject_entity_id = "01JC0GATEWAYQ0CA1ACT0R0000"
grantee_entity_id = "01JC0GATEWAYQ0CA1ACT0R0000"

[[consent.grants]]
purpose = "operation"
data_categories = ["timeline"]
export_permitted = false
fork_permitted = false
```

`fork_permitted` is optional and defaults to `false`: a consent permits Forks of the Timelines it
governs only when the document sets it to `true`, and a recorded grant must carry the same value or
the run is refused like any other policy mismatch. A store provisioned before the field existed has
every consent unforkable, and its provisioning digest is unchanged.

A consent governs the granted operations whose purpose is its `purpose` (`operation`, `read` or
`action`) and whose resource is one of its `data_categories`; every operation is governed by at
most one consent, and at least one operation by none. No consent governs `session.read`,
`consent.revoke` or `gateway.network.v1`: the owner's exempt set keeps reading the Session
available, revoking must stay possible after any revocation, and the network capability
authorizes no data operation. All consents of one Principal share one subject and one grantee, the
subject of its one consent Timeline.

Each consent is recorded as one `consent.granted.v1` Event on that Timeline, a root Timeline under a
fixed identity that no client can create, read or append. `provision-local-principal` signs it under
the Gateway's identity `piglor-gateway` and encrypts its purpose under the subject's person key, so
it needs [resident keys](#resident-keys). Neither `serve` nor an HTTP route writes a grant. The
command then gives each consent its own consent-bound grant of exactly the operations it governs.
Until those are committed, every operation a consent governs is refused.

With keys on, one run does all of it. A new host runs the command twice, with the same document:

1. Start the Gateway once, so that it creates and binds the store, and stop it.
2. Run `provision-local-principal`. Without a key file it records the root grant, opens the consent
   Timeline, says that the consent grants are still to be recorded and exits with 0.
3. Run `provision-trust-state` and `provision-local-erasure`, and sign the erasure bundle, as
   [Local erasure authority](#local-erasure-authority) says.
4. Serve with `--require-local-erasure`, which shows that this setup is complete, and stop the
   Gateway.
5. Switch resident keys on (see [Resident key commands](#resident-key-commands)).
6. Make the Gateway's signing key, an Ed25519 seed, as an encrypted credential:

   ```bash
   head -c 32 /dev/urandom | systemd-creds encrypt --name=pigloros.gateway-revocation-signer \
     --with-key=host+tpm2 --tpm2-pcrs= - /etc/credstore.encrypted/pigloros.gateway-revocation-signer.cred
   ```

7. Start `piglor-gateway-local-principal-provision.service` again, and then the Gateway.

[Installing on a host](#installing-on-a-host) has the commands.

The unit loads the document by its path, and by name from the credential store
`pigloros.gateway-revocation-signer`, `pigloros.resident-keys`, `pigloros.local-erasure-bundle`,
`pigloros.local-erasure-bundle-signature` and `pigloros.release-trust`, so it runs whether or not
they exist yet. A store with an erasure identity needs the last three: between
`provision-local-erasure` and the installed signed bundle the command is refused. It opens such a
store through the Local erasure recovery, so it also runs after an erasure has finished.

Before it records a grant, the command opens the key file under the lock that the running Gateway
holds, and runs the start check of `serve`. It is refused while the Gateway runs, where a start would
be, while an erasure is running, and while one that this Principal can ask for has to be repeated. It
registers the signing identity if the store has none, and never replaces its key. When a backup is
set up and no key that a confirmed copy holds is left, it is refused too: start the Gateway until it
has confirmed a copy, stop it and run the command again. The shipped unit names the second place
`/mnt/keys/gateway`, which the command only reads. For another directory, give the command the same
`--resident-second-place <directory>` as `serve`, in a drop-in that replaces `ExecStart`.

A run that stopped is finished by another one: the grants already recorded must be the document's
first consents, and it goes on with the next. Anything else, such as another document or a store
that holds another Principal, is refused and nothing is written for it. An exact retry records
nothing. On an [owner store](#owner-store-deployment) the owner process records the grants instead,
signed by `piglor-owner`, and no command commits their consent-bound grants on an installed store.

`POST /v1/me/consent-revocations` revokes one consent the Session lists, named by its
`consent_ref`, under the `consent.revoke` grant. The host appends its `consent.revoked.v1` Event
while it holds the authority commit fence exclusively, after every operation admitted before has
completed, and recomposes its consents before the next decision; from then on every operation the
consent governs, a World action included, is `403 revoked`, while every other operation stays
available. Revoking a revoked consent returns the original revocation (`200`), byte for byte: its
`generation` is its fence and its `mode_profile` the binding its commit was produced under. The
host reads the consent Timeline head before every decision, and a restarted host recomposes every
revocation from it. Once another process records anything to the store, the host fails closed
(`503 temporarily-unavailable`) on every read of the consent Timeline, so a revocation recorded
there makes every decision the host's grants cover fail closed until the host restarts; the
restarted host then sees it.

### Preferences and OptionSpecs

`POST /v1/preferences` and `POST /v1/option-specs` create revision 1 of a user-authored
Preference or OptionSpec, or with `parent` its next revision; `GET .../{id}/revisions/{revision}`
reads one. Each needs its own grant, and the acting entity is the revision's subject: only that
subject is answered, any other caller gets `404`. The Gateway stores the revisions in its own
database tables, outside every Timeline, each in one transaction with its idempotency record and
the execution-mode binding it was produced under, so they survive a restart. A parent must be the
current head (`409 append-conflict`), and only `Idempotency-Key` makes a retry return the original
revision. Erasure (the host-only `GatewayRevisionPortV1::erase_gateway_revision`, which the subject
erasure workflow drives) deletes the row under `secure_delete`, checkpoints the write-ahead
log, rewrites the request digest of the idempotency record to a constant and keeps a payload-free
tombstone, so the subject then reads `410 deleted`, its retries under the key answer `410` and
every other caller gets `404` (or `409` for a retry under the same key). The contract README states the digests.

The content of a revision is stored encrypted under its subject's person key, so creating one needs a
host with [resident keys](#resident-keys): without them a create is `409 incompatible-profile` and
nothing is stored. The subject's first create assigns the key. Once an erasure has made the key
pending, the subject's revisions read `410 deleted`, and after it destroyed the key, copies of the
rows in older database files can't be read and their digests don't help to guess them. A database
that holds revisions of an earlier version, whose content is clear text, is made again.

### World bodies

The bodies a World action may act on come from an operator-configured list, not from the Local
Principal document. `provision-world-bodies` records it once or again, offline, under its own
[systemd unit](../../deploy/systemd/piglor-gateway-world-bodies-provision.service) while the
Gateway is stopped. Its one credential, `pigloros.world-bodies` (at most 16 KiB), is a closed TOML
document of 1 to 256 distinct canonical upper-case ULIDs:

```toml
schema_version = 1
bodies = ["01JC0GATEWAYQ0CA1B0DY00001", "01JC0GATEWAYQ0CA1B0DY00002"]
```

```bash
systemd-creds encrypt --name=pigloros.world-bodies \
  --with-key=host+tpm2 --tpm2-pcrs= world-bodies.toml pigloros.world-bodies.cred
install -o root -g root -m 0600 pigloros.world-bodies.cred \
  /etc/credstore.encrypted/pigloros.world-bodies.cred
systemctl start piglor-gateway-world-bodies-provision.service
```

Any other schema version, member, duplicate, lower-case or malformed ULID, or a list of 0 or more
than 256 bodies is refused before anything is written. Each run appends one
`gateway.world-bodies.v1` Event to the host Timeline `world-bodies`, whose payload is the
deterministic CBOR record `["WBD1", 1, [sorted ULID text, ...]]`; the latest record wins, so
rotating the list is another run. No client route reaches that Timeline, and it counts against
neither the client root-Timeline ceiling nor erasure. Its Event ceiling is the 10,000 Events of any
Timeline, so after 10,000 runs the command is refused: a refused run appends no Event but still
invalidates outstanding cursors. `serve` reads the latest
record at start-up, scanning at most 10,000 Events: a store with no record has no bodies, and a
record that is not the canonical encoding of its bodies refuses start-up. The body list is part of
the Gateway's configuration identity, so a rotation changes it.

**Credentials.** The command opens the store as the key-less roots do: under the shared mode lock
and through the Local erasure recovery, so it also works on a store that holds active or finished
erasure requests. The credential directory
`/run/credentials/piglor-gateway-world-bodies-provision.service` must hold exactly the credentials
the store requires, and the shipped unit loads only `pigloros.world-bodies`, which is what a store
without an erasure store identity needs. Once `provision-local-erasure` has recorded the identity,
add a drop-in, `piglor-gateway-world-bodies-provision.service.d/local-erasure.conf`, that loads the
three trust credentials as well; the trust state store `/var/lib/pigloros/trust-state.db` lies
under the unit's `ReadWritePaths=/var/lib/pigloros`:

```ini
[Service]
LoadCredentialEncrypted=pigloros.local-erasure-bundle:/etc/credstore.encrypted/pigloros.local-erasure-bundle.cred
LoadCredentialEncrypted=pigloros.local-erasure-bundle-signature:/etc/credstore.encrypted/pigloros.local-erasure-bundle-signature.cred
LoadCredentialEncrypted=pigloros.release-trust:/etc/credstore.encrypted/pigloros.release-trust.cred
```

A set that does not match the store, trust credentials without an erasure identity or missing
with one, is refused with the payload-free credentials error, and nothing is written.

**Cursors.** Opening the `world-bodies` Timeline publishes a new inventory generation even when
it already exists. Every run therefore invalidates every outstanding Event cursor, including a
receipt's `next_cursor`, which then answers `409 append-conflict`; restart such a read from a fresh
`from_seq`.

### Session

`GET /v1/session` is a protected read like every other operation: the request names its
actor, and the Principal's grant must cover that actor and `session.read`. The answer is derived
by the host alone: the Principal's ID and the actors of its grant, the names of every grantable
operation and capability its recorded grant covers for that actor (decided by the same evaluator
as every request, recording nothing), its consents (each named by the `EventId` of its
`consent.granted.v1` Event, `granted` or `revoked`), the current execution mode with the operator's `--network-grant` values and the
Principal's network posture (`absent` in Air-Gapped mode; `capability-granted` in Local mode only
with `gateway.network.v1`, otherwise `denied`), and the EPF1 `execution_profile`, which is
`unavailable` in the release composition. `generation` is the head position of the recorded authority (both grants when it
binds consents) plus the consent Timeline head, so it advances with every grant, consent or
revocation. The contract's `Session` schema states the provenance digest.

**One Principal per database.** A database holds exactly one Local Principal, and rotation or a
changed grant is not supported yet. Provisioning a different document is refused with
`a different Local Principal`. To recover, provision the original document again (an exact retry
succeeds), or stop the Gateway, create a new database and provision the new document into it.

### Local erasure authority

The single-host erasure authority is activated by a bundle that a TPS1 root signs. Its
offline first step is the one-shot
[systemd unit](../../deploy/systemd/piglor-gateway-local-erasure-provision.service), run after the
Local Principal is provisioned:

```text
piglor-gateway provision-local-erasure <sqlite-path> --issued-by <erasure-bundle/...>
    --signer-owner <owner-id> --out <absolute-path> [--expiry <unix-seconds>]
    [--signer-epoch <epoch>] [--rotation routine|compromise]
```

The unit reads exactly two credentials: `pigloros.local-erasure-signer`, the role-2 signer's
32-byte Ed25519 seed, and `pigloros.release-trust`, the deployment release anchor that
authenticates the installed TPS1 of the trust state store at `/var/lib/pigloros/trust-state.db`:

```toml
policy_id = "pigloros-local"
operator_public_key = "<64 lowercase hex characters>"
genesis_digest = "<64 lowercase hex characters>"
deployment_scope = "local"
```

An Air-Gapped deployment sets `deployment_scope = "air-gapped"` and also
`drift_margin_seconds = 86400`, the largest clock error it allows. The margin is fixed: a
credential with any other value is invalid. The credential and the check of
[installed execution profiles](#installed-execution-profiles) use the same constant,
`AIR_GAPPED_DRIFT_MARGIN_SECONDS`.

The operator key is never one of the public test keys of this repository: the keys of the seeds in
[`fixtures/conformance/trust`](../../fixtures/conformance/trust/README.md) and the Draft
authority's key. A credential that names one is invalid, and the build refuses a release table whose
anchor names one.

The command first claims `--out`, an absolute path, as a new file with mode `0600`: an existing
file is refused before the store is touched, and the claimed file is removed again if a step fails
or panics before the bundle is written and synced. A run killed outright can leave an empty `--out` behind; it holds no bundle and
is safe to delete before the next run. The installed TPS1 must not be past its
`offline_valid_through`, `--issued-by` must name a current, unrevoked TPS1 root with the
`erasure-bundle/` key id prefix, and the TPS1 must not revoke the signer key
`erasure-signer/<64 hex>`. The `<sqlite-path>` must already be a bound Gateway store; a path that
names no file is refused before the mode lock is taken, so neither a database nor a lock file is
created for it. Provisioning then registers the signer key in the key registry under
`(--signer-owner, role 2, --signer-epoch)`, writes the store's erasure identity once from 32 random
bytes, opens the Erasure Host Timeline `pigloros.local-erasure.host` (the ULID prefix of
`CA("ELHT1", [store_identity])`), and writes the unsigned ELB1 to the claimed file. The holder of
the `erasure-bundle/` root signs it into ELB1S, on another machine if the key lives there, with
[`sign-conformance-report`](../../fixtures/conformance/trust/README.md#erasure-bundles).

An exact re-run emits the same bundle. A routine signer rotation re-runs it with a new signer
credential, a higher `--signer-epoch` and a new `--out`. A re-run on a store that already has its
Erasure Host Timeline writes only through the store itself, so it also works once the store holds
erasure requests; a store that holds erasure requests but has no Erasure Host Timeline is refused.
The key registry refuses another key for a registered identity, a lower epoch and a reused key. A
new signer epoch becomes the key registry's only active role-2 key, so the old signer can sign
nothing more, not even for a request pinned to its bundle. A routine rotation (the default
`--rotation routine`) is therefore refused, before any write, while any erasure request pins a
bundle: one frozen before its first attempt, or with an active attempt. Let the driver close those
attempts first, then rotate. On a host with resident keys an attempt whose person key the key file
refuses to delete stays open until the key is gone (see [Resident keys](#resident-keys)), so a
routine rotation can be refused for a year or more. After a key compromise, revoke the old signer key
`erasure-signer/<64 hex>` (and the
[bundle root](../../fixtures/conformance/trust/README.md#revoking-a-bundle-key), if it is compromised
too) in the installed TPS1, then
re-run with `--rotation compromise`: the command registers the new key only once the TPS1 revokes the
old signer key and the root or signer of every pinned bundle. Requests pinned to the revoked bundle
stay contained. A re-run with the registered key changes nothing. The pin check and the key registration are
two steps, so run the command only with the Gateway stopped: a serving Gateway could pin a bundle
between them. The unit's `Conflicts=piglor-gateway.service` does this; never run it beside a
serving Gateway by other means. The
command holds the store lock shared, like every offline writer; the unit's
`Conflicts=piglor-gateway.service` stops `serve` while it updates the key registry. The unit writes
`/var/lib/pigloros/local-erasure-bundle.elb1`: move the file away once it is signed. The unit names
the root `erasure-bundle/local`. To name another root, add a drop-in,
`piglor-gateway-local-erasure-provision.service.d/erasure-root.conf`:

```ini
[Service]
Environment=PIGLOR_ERASURE_ROOT=erasure-bundle/airgap
```

A `--signer-epoch` or `--rotation` still needs a drop-in that replaces `ExecStart`.

Once the file is synced, the command prints one line to standard output (the unit's journal):
`signer_key_id erasure-signer/<64 lowercase hex characters>`. `sign-erasure-bundle` shows the same
label and value before it asks for the passphrase; compare the two. A refused run prints no such
line. If the line cannot be written, the command fails but the bundle file stays: the store is
provisioned, and `sign-erasure-bundle` still shows the id.

> **Warning:** the default `--expiry 0` emits a bundle that never expires: it stays valid until a
> TPS1 revokes its root or signer key. Pass `--expiry <unix-seconds>` for a bundle that lapses on
> its own. The unit's fixed `--out` also makes every re-run fail with `--out must name a new file`
> until the previous bundle is moved away.

#### Trust policy operations

Three one-shot units work on the trust state store. Each reads only the `pigloros.release-trust`
credential and leaves an audit record on success:

- [`piglor-gateway-trust-state-provision.service`](../../deploy/systemd/piglor-gateway-trust-state-provision.service)
  runs `provision-trust-state /var/lib/pigloros/trust-policy-genesis.tps1` and creates the store
  from that signed genesis TPS1. See [First provisioning](#first-provisioning).
- [`piglor-gateway-trust-policy-advance.service`](../../deploy/systemd/piglor-gateway-trust-policy-advance.service)
  runs `advance-trust-policy /var/lib/pigloros/trust-policy-successor.tps1` and installs that signed
  successor TPS1. It must have a higher epoch and name the digest of the installed TPS1. The
  `pigloros` service user must be able to read the file.
- [`piglor-gateway-trust-clock-reset.service`](../../deploy/systemd/piglor-gateway-trust-clock-reset.service)
  runs `reset-trust-clock`. Use it only after correcting an Air-Gapped host clock that was set too
  far ahead. It never changes the TPS1.

> **Warning:** a successor TPS1 that is expired, or within the Air-Gapped drift margin of its expiry, is
> refused and nothing is saved. Unless that exact TPS1 was already installed, its revocations are not
> active until you sign and install a TPS1 with a later expiry.

The Local erasure authority reads the TPS1 when `serve` starts, so restart the Gateway after
installing a successor. The profile gate of [installed execution profiles](#installed-execution-profiles)
reads it on every fresh request and needs no restart.

#### Installed execution profiles

At start, `serve` installs the `live-*`, `replay-v1` and `deterministic-*` EPF1 of its mode's
deployment scope from the release table, against the TPS1 of `/var/lib/pigloros/trust-state.db` under the table's
anchor for that scope. It opens the store once and writes no successor TPS1; an Air-Gapped
installation may advance the UTC high-water mark. A build without a
[release table input](#release-execution-profile-table) has an empty table, installs nothing and
does not open the store for profiles.

A tuple that fails installation is left uninstalled and named on standard error, and the other
tuples stay installed. The Draft `replay-v1` test record passes the row rules; the build refuses it
in a release table, and installation refuses it again. A `deterministic-*` profile is also left
uninstalled unless its EPF1 names the Driver order this build runs, `society-area-a-driver`,
`society-area-b-driver`, `society-area-c-driver`. A trust state that does not open, or a table
without one anchor for the scope, leaves every tuple uninstalled. Neither stops `serve`. An
Air-Gapped profile is also left uninstalled, and named on standard error, unless its EPF1 states the
digest of the [bundle closure](#release-bundle) that `serve` verified.

Each fresh `createDecisionPreview` checks the requested tuple and the scope's live tuple against one
read of the current TPS1, without writing to the store. A revocation, an expired TPS1, a clock
behind the Air-Gapped mark or an unreadable store therefore answers `409 incompatible-profile` from
the next request on; exact retries never run the check. No Decision Preview is served under
`replay-v1`, and a `live-*` or `deterministic-*` profile stays `409 incompatible-profile` unless
[positive registration](#positive-registration) is active.

#### Positive registration

`serve --allow-positive-registration` is off by default, and the shipped units keep it off. Without
it nothing is registered. The operator turns it on for preliminary and measurement runs, turns it
off again afterwards, and leaves it on only once the release is activated. To turn it on, add the
option to the `ExecStart` of a drop-in for the serve unit; a host with the
[Local erasure drop-in](#serving-with-the-local-erasure-authority) adds it to that command.
`--owner-store` refuses the option.

The option grants nothing by itself. At start, `serve` registers only where the mode's `live-*`
profile is installed, which needs a release table that holds it and a current TPS1 under the
table's anchor. It then registers, under that profile:

- the reviewed Gateway action entry, `gateway-world-actions`, which serves `submitAction` and is
  what a fresh Decision Preview requires; and
- the World catalogue, which serves `submitSimulatedAction`.

Both are configured with the recorded [world bodies](#world-bodies). A refusal never stops `serve`:
everything else is served as before, and standard error says whether registration is active and
whether a World catalogue is composed, with the cause. An Air-Gapped Gateway installs its live
profile only when the release table's Air-Gapped profiles name the manifest digest of the
`--bundle` closure.

Each fresh request under the registration reads the current TPS1, so any refusal of the live row
stops it without a restart: a revocation, an expired TPS1, a dropped signing root or profile
minimum, a failed Air-Gapped clock check, or a trust state that cannot be read at that moment. A
fresh Decision Preview, `submitAction` and `submitSimulatedAction` are then
`409 incompatible-profile`, no approver runs, and there is no Event, no factual Timeline and no
quota count. A retry of an action accepted earlier still answers its stored result, and reads,
exports and `appendSignal` are unchanged. A later TPS1 that accepts the row again lets requests
through without a restart.

A `serve` that starts while the row is refused registers nothing until it is restarted.
`submitAction` then still answers exact retries and is otherwise `400 unsupported-version`, and a
simulated action that finds no preview or no receipt is `409 incompatible-profile`, while an exact
retry of an accepted one still answers its stored result.

#### First provisioning

Run this once on a new host, before `provision-local-erasure`:

1. Install the release trust credential as
   `/etc/credstore.encrypted/pigloros.release-trust.cred`. Its `genesis_digest` is the BLAKE3
   digest of the genesis TPS1.
2. Create the state directory, which systemd otherwise creates only when a unit first starts:
   `install -d -o pigloros -g pigloros -m 0700 /var/lib/pigloros`.
3. Copy the genesis TPS1 (epoch 1, no predecessor, signed by the release operator key) to
   `/var/lib/pigloros/trust-policy-genesis.tps1`, readable by the `pigloros` service user.
4. Run `systemctl start piglor-gateway-trust-state-provision.service` and check that it succeeded.

The command creates `/var/lib/pigloros/trust-state.db` with mode `0600`, and on an Air-Gapped
deployment records the current time as the UTC high-water mark. A genesis TPS1 that is expired, or
within the Air-Gapped drift margin of its expiry, is refused; sign one with a later expiry and pin
its digest in the credential. An existing store is refused and never changed. A leftover
`trust-state.db-wal` or `trust-state.db-journal` without a store is refused too, because `SQLite`
would replay it into the new one; move the whole earlier store away only if you mean to discard its
revocations.

A refused run creates no store, and a failed or killed run normally leaves none, so it can simply be
run again. The complete store can nevertheless exist when the final directory sync or the success
report write failed, or the run was killed after the store was put in place. A rerun then answers
`deployment trust state is already provisioned`, which means the store is there. A killed run can
also leave a hidden `.trust-state-*` directory in `/var/lib/pigloros`; it is safe to delete.

#### Serving with the Local erasure authority

`serve --require-local-erasure` composes the Local erasure authority over the `SQLite` store; it
needs the store path and runs only under the serve unit, whose credential directory
`/run/credentials/piglor-gateway.service` then holds exactly these four credentials (and the three
Fork-admission credentials when `--require-local-fork-authority` is also given, the file key on
a host with [resident keys](#resident-keys), and the [export signing key](#export-signing-key)):

| Credential | Content |
|---|---|
| `pigloros.local-erasure-bundle` | the ELB1 bytes `provision-local-erasure` wrote |
| `pigloros.local-erasure-bundle-signature` | the ELB1S bytes the `erasure-bundle/` root signed |
| `pigloros.local-erasure-signer` | the role-2 signer's 32-byte Ed25519 seed, the key the bundle pins |
| `pigloros.release-trust` | the deployment release anchor (the TOML document above) |

Both serve modes read the installed TPS1 from the trust state store at
`/var/lib/pigloros/trust-state.db` through the same loader as `provision-local-erasure`; an
Air-Gapped deployment seeds that store with its bundled genesis TPS1 through
`provision-trust-state`, then installs any successor with `advance-trust-policy`. Under the store
lock and before the erasure host opens, the Gateway checks the bundle against the TPS1, this
binary's policy and executor, the store's Local Principal and erasure identity and the key
registry. Any credential,
trust, store or bundle error refuses startup with a payload-free reason; the Gateway never falls
back to the closed erasure authority when the flag is given. Without the flag (and on a Memory
store, which the flag refuses, or a non-Linux build) the Gateway composes the closed erasure
authority, which admits no Local erasure and refuses a store that holds erasure requests.

The shipped serve units do not pass the flag. A drop-in adds it with the four credentials, and adds
`--require-export-signer` with the [export signing key](#export-signing-key): install
[`local-erasure.conf`](../../deploy/systemd/drop-ins/local-erasure.conf) for the Local unit, or
[`air-gapped-local-erasure.conf`](../../deploy/systemd/drop-ins/air-gapped-local-erasure.conf) for
the Air-Gapped unit, as `/etc/systemd/system/piglor-gateway.service.d/local-erasure.conf`. To serve
[Local Fork admission](#local-fork-admission) too, install both drop-ins and a third one,
`zz-fork-and-erasure.conf`, because only the last `ExecStart` counts:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/piglor-gateway serve --profile gateway-mode-local-v1 127.0.0.1:8080 /var/lib/pigloros/gateway.db --require-local-fork-authority --require-local-erasure --require-export-signer --resident-second-place /mnt/keys/gateway
```

On an Air-Gapped host use `gateway-mode-air-gapped-v1` there and add
`--bundle /usr/share/pigloros/closure`. The erasure drop-in lets the unit write the second place.

##### Resident keys

On a host with a [resident key file](#resident-key-commands), `serve` reads it under
`--require-local-erasure`. Both serve units load its file key, the credential
`pigloros.resident-keys`, from the credential store; a host without resident keys has no such
credential and starts without it. `--resident-second-place <directory>` names the second place,
which `ReadWritePaths=` must allow. The erasure drop-ins name `/mnt/keys/gateway`: mount the disk
there. `serve` looks at it only once a backup is set up, and starts without the directory. Without `--require-local-erasure` such a host, or one that has noted a key file, refuses to start.

Before it opens its routes the Gateway runs the start check of the key file against the database
and finishes what an interrupted run left. A start that the check refuses changes nothing and says
what to do. While it serves, it keeps ready keys, writes and confirms the backup copy, drops old
entries of the deletion log and writes the status that `resident-keys status` prints.

The key of a person protects their [Preferences and OptionSpecs](#preferences-and-optionspecs) and
the purposes of their [consents](#consents), and
`getErasure` answers `deletion_final`: `true` once the erasure has its receipt and a confirmed copy of
the key file, or the key file while no copy is begun, holds its entry of the deletion log. An erasure
that deleted no key gets that entry at the next start.

An erasure destroys the person key first. If the key file refuses, because its deletion log is full
or the file can't be written, the rest of the person's data is erased at once and the key deletion is
tried again until it works. Until then access stays frozen, the request has no receipt, the subject
can't ask for another erasure or agree to be remembered, and the erasure bundle stays pinned. The
status says how many keys are stuck, since when, why and until when the bundle holds. If the file
can't be written, make it writable first, and restart the Gateway if the keys stay. Revoking the old
signer key only unblocks the bundle: it abandons the stuck request, which never gets a receipt.

After an older database is put back, an erasure that the deletion log names but the database lacks
has to be run again: until the subject has requested it and the driver has run it, every route but
health and the erasure routes is `503 erasure-repeat-required`, and the Fork-admission socket
answers `authority-unavailable`.

Once the host is recovered, a startup sweep deletes unreferenced erasure evidence objects once and
logs only its count (`Swept(n)` or `Skipped`); a skipped sweep never fails startup. The erasure
driver then runs once at startup and every 10 seconds (the compiled `LOCAL_ERASURE_DRIVER_TICK`).
An erasure admission wakes the driver immediately. Each run submits one driver step per
store command until no request has a step due, so other Gateway requests interleave between steps,
and logs how many request steps failed and were deferred to a later run, when any were. Composition
opens only an existing store bound to a compiled execution mode; it never creates a database. **The step that purges the local replica runs `VACUUM` inside its one
store command and holds every other Gateway request for its duration**, which grows with the store.

**Closing admissions.** `piglor-gateway erasure-admissions close <sqlite-path>` durably closes new
erasure admissions, `open` reopens them, and `status` prints `Erasure admissions: open` or
`closed`. `close` and `open` print one audit line naming the previous and the new state, such as
`Erasure admissions closed (were open)`. `close` and `open` take the store's exclusive mode lock, so
they refuse to run while `serve` holds the store: stop `serve`, change the record, and start `serve`
again (a commit from another process would make a serving host fail closed, `getErasure` and the
driver included; see [SQLite and host ownership](#sqlite-and-host-ownership)). `status` takes the
shared lock and only reads the record. Every verb refuses an unbound store and runs in every mode,
Air-Gapped included. A store without the record is open. The erasure host reads the record on every
submission and applies it after the exact-replay check: while it is closed a fresh `requestErasure`
is `503 erasure-admissions-closed` (not retryable) and nothing is retained, while an exact retry of
an admitted request still answers its receipt. `getErasure`, the driver and its startup sweep never
read the record, so every admitted request still completes, also across a restart. A record that
cannot be read refuses fresh requests as a retryable `503 temporarily-unavailable`.

**Rollout.** On a store bound by a first `serve`:

1. `provision-local-principal` (the Local Principal); with [consents](#consents), it runs again
   once resident keys are on;
2. `provision-local-fork-authority`, when the deployment admits Local Forks;
3. `provision-trust-state`, when the host has no trust state store yet (see
   [First provisioning](#first-provisioning));
4. `provision-local-erasure`, then sign the emitted ELB1 into ELB1S with the `erasure-bundle/`
   root, offline;
5. install the four credentials above as encrypted credentials of the serve unit and the erasure
   drop-in.

[Installing on a host](#installing-on-a-host) has the commands. `provision-local-principal` opens
a store with an erasure identity through the Local erasure recovery, so it also runs after erasure
requests. So does a re-run of `provision-local-erasure` on a store that already has its Erasure
Host Timeline. The other provisioning commands keep the closed erasure authority, so they must run
before the first erasure request: a store that holds one refuses them. A serve that requires the
Local erasure authority refuses to start without the trust state store and the four credentials. A
store that holds erasure requests also refuses the closed composition if the flag is removed.

### Separate deterministic experiment host

The Gateway remains an ingress/store façade; it does not run simulation drivers. A store a Gateway
has served is bound to its execution mode, and only Gateway processes write a bound store, so
`pos-experiment` cannot append to it. Use a separate SQLite file for the simulation demo; see the
[`pos-experiment` demo guide](../pos-experiment/README.md).

Binding a non-loopback address (with `--network-grant public-read-only`) serves only the public
Prediction Ledger routes: `GET /`, `GET /health`, `GET /ledger` and
`GET /v1/ledger`. Timeline polling and all mutation routes are absent from that
public surface. The loopback listener adds those operations behind the Local
Principal authorization boundary.
Bind `127.0.0.1` to use the complete local Gateway API. The Compose default
publishes the container only on the host loopback interface; an intentional
public Ledger deployment may publish the container port because its
non-loopback listener is spectator-only.

## Installing on a host

This sets up one Gateway, Local or Air-Gapped, from a new machine. Run the commands as root. The
host needs systemd 255 or newer on Linux 6.4 or newer, a TPM2 (`systemd-creds has-tpm2`; a virtual
TPM counts), `curl` and, for database backups, `python3` with its `sqlite3` module. Build the
binary on Linux, on a distribution release no newer than the host's:

```bash
cargo build --locked --release --bin piglor-gateway   # target/release/piglor-gateway
```

A [release bundle](#release-bundle) holds the binary, `deploy/systemd` and the closure an
Air-Gapped host needs, so it replaces this build.

You also need a computer of your own for the signing keys. They never go to the host. On it,
[build `sign-conformance-report`](../../fixtures/conformance/trust/README.md#production-keys-and-records)
and make the operator key and the erasure bundle key.

On the host, copy the files and folders inside [`deploy/systemd`](../../deploy/systemd) and the
`piglor-gateway` binary into one directory, for example `/root/import`, and run every command below
there. An Air-Gapped host gets them as in
[Moving files to an Air-Gapped host](#moving-files-to-an-air-gapped-host).

### Install the binary and the units

```bash
useradd --system --user-group --no-create-home --home-dir /var/lib/pigloros \
  --shell /usr/sbin/nologin pigloros
install -o root -g root -m 0755 piglor-gateway /usr/bin/piglor-gateway
install -d -o root -g root -m 0700 /etc/credstore.encrypted
install -o root -g root -m 0644 piglor-gateway-*.service /etc/systemd/system/
install -o root -g root -m 0644 journald@pigloros.conf /etc/systemd/
```

The last line bounds the Gateway's own [journal](#logs-and-metrics).

Install the database backup script too:

```bash
install -o root -g root -m 0755 piglor-gateway-database.py /usr/local/sbin/piglor-gateway-database
```

[The operator runbook](../../docs/gateway-operator-runbook.md) says how to back up, restore, upgrade
and roll back with it.

Then install one serve unit. A host has the Local or the Air-Gapped one, never both, and never the
[owner store](#owner-store-deployment) set. For a Local host:

```bash
install -o root -g root -m 0644 piglor-gateway.service /etc/systemd/system/
```

For an Air-Gapped host, from an unpacked [release bundle](#release-bundle):

```bash
install -o root -g root -m 0644 air-gapped/piglor-gateway.service /etc/systemd/system/
install -d -o root -g root -m 0755 /usr/share/pigloros
rm -rf /usr/share/pigloros/closure
cp -r <bundle>/closure /usr/share/pigloros/closure
chmod -R u=rwX,go=rX /usr/share/pigloros/closure
piglor-gateway verify-bundle /usr/share/pigloros/closure
```

### First start

The first start creates the store and binds it to the unit's [execution mode](#execution-mode). It
needs no credential. Start it:

```bash
systemctl daemon-reload
systemctl start piglor-gateway.service
```

Wait until `/health` answers. On a Local host:

```bash
curl --fail --retry 30 --retry-delay 1 --retry-connrefused http://127.0.0.1:8080/health
```

On an Air-Gapped host only the unit's network namespace reaches it:

```bash
nsenter --target "$(systemctl show --property=MainPID --value piglor-gateway.service)" --net \
  curl --fail --retry 30 --retry-delay 1 --retry-connrefused http://127.0.0.1:8080/health
```

If it does not answer, `journalctl --namespace=pigloros -u piglor-gateway.service` says why.
Then stop it:

```bash
systemctl stop piglor-gateway.service
```

### Provision

The Gateway stays stopped. Each `systemctl start` below waits for its command and fails when the
command fails; the unit's journal holds the reason. Run `umask 077` in this shell first.

1. **Local Principal.** Write `local-principal.toml` as in [Local Principal](#local-principal).
   List every operation you need: a store's Principal cannot be changed later. Without a
   `[consent]` table one run provisions it. With one, this run says that the consent grants are
   still to be recorded; a second run records them once
   [resident keys are on](#switch-on-resident-keys). An Air-Gapped document must not hold
   `gateway.network.v1`.

   ```bash
   systemd-creds encrypt --name=pigloros.local-principal --with-key=host+tpm2 --tpm2-pcrs= \
     local-principal.toml /etc/credstore.encrypted/pigloros.local-principal.cred
   systemctl start piglor-gateway-local-principal-provision.service
   ```

2. **Fork authority.** Skip it. It belongs to [Local Fork admission](#local-fork-admission), which
   this setup does not use.

3. **World bodies** (optional). See [World bodies](#world-bodies). Running it now avoids the extra
   drop-in it needs after step 5.

4. **Trust state.** On your computer, make the genesis TPS1 as in
   [Trust snapshots](../../fixtures/conformance/trust/README.md#trust-snapshots), with the root
   `erasure-bundle/local` (Local) or `erasure-bundle/airgap` (Air-Gapped), and write
   `release-trust.toml`, the [release anchor](#local-erasure-authority) for that TPS1. Copy both to
   the host, then, with your TPS1's file name:

   ```bash
   systemd-creds encrypt --name=pigloros.release-trust --with-key=host+tpm2 --tpm2-pcrs= \
     release-trust.toml /etc/credstore.encrypted/pigloros.release-trust.cred
   install -o root -g pigloros -m 0640 local-e1.tps1 \
     /var/lib/pigloros/trust-policy-genesis.tps1
   systemctl start piglor-gateway-trust-state-provision.service
   ```

5. **Erasure bundle.** Make the signer seed on the host. It goes straight into the encrypted
   credential, so this is its only copy:

   ```bash
   head -c 32 /dev/urandom | systemd-creds encrypt --name=pigloros.local-erasure-signer \
     --with-key=host+tpm2 --tpm2-pcrs= - /etc/credstore.encrypted/pigloros.local-erasure-signer.cred
   ```

   An Air-Gapped host names its own root first:

   ```bash
   mkdir -p /etc/systemd/system/piglor-gateway-local-erasure-provision.service.d
   printf '[Service]\nEnvironment=PIGLOR_ERASURE_ROOT=erasure-bundle/airgap\n' \
     > /etc/systemd/system/piglor-gateway-local-erasure-provision.service.d/erasure-root.conf
   systemctl daemon-reload
   ```

   Then write the bundle and note the `signer_key_id` line:

   ```bash
   systemctl start piglor-gateway-local-erasure-provision.service
   journalctl -u piglor-gateway-local-erasure-provision.service
   ```

   Copy `/var/lib/pigloros/local-erasure-bundle.elb1` to your computer and
   [sign it](../../fixtures/conformance/trust/README.md#erasure-bundles) with that host's bundle
   key. Check that the `signer_key_id` shown is the one you noted. Copy the `.elb1s` back, then:

   ```bash
   systemd-creds encrypt --name=pigloros.local-erasure-bundle --with-key=host+tpm2 --tpm2-pcrs= \
     /var/lib/pigloros/local-erasure-bundle.elb1 \
     /etc/credstore.encrypted/pigloros.local-erasure-bundle.cred
   systemd-creds encrypt --name=pigloros.local-erasure-bundle-signature --with-key=host+tpm2 --tpm2-pcrs= \
     local-erasure-bundle.elb1s \
     /etc/credstore.encrypted/pigloros.local-erasure-bundle-signature.cred
   mv /var/lib/pigloros/local-erasure-bundle.elb1 /root/
   ```

6. **Export signing key.** Make its seed on the host, again straight into the encrypted credential,
   then register it and read the public key line:

   ```bash
   head -c 32 /dev/urandom | systemd-creds encrypt --name=pigloros.gateway-export-signer \
     --with-key=host+tpm2 --tpm2-pcrs= - /etc/credstore.encrypted/pigloros.gateway-export-signer.cred
   systemctl start piglor-gateway-export-signer-provision.service
   journalctl -u piglor-gateway-export-signer-provision.service
   ```

   Keep the line; [Export signing key](#export-signing-key) says what to do with it.

### Serve

Add the erasure drop-in. On a Local host:

```bash
mkdir -p /etc/systemd/system/piglor-gateway.service.d
install -o root -g root -m 0644 drop-ins/local-erasure.conf \
  /etc/systemd/system/piglor-gateway.service.d/local-erasure.conf
```

On an Air-Gapped host:

```bash
mkdir -p /etc/systemd/system/piglor-gateway.service.d
install -o root -g root -m 0644 drop-ins/air-gapped-local-erasure.conf \
  /etc/systemd/system/piglor-gateway.service.d/local-erasure.conf
```

Then start the Gateway and enable it for the next boot:

```bash
systemctl daemon-reload
systemctl enable --now piglor-gateway.service
```

Check `/health` as after the [first start](#first-start). Later changes of the TPS1 are in
[Trust policy operations](#trust-policy-operations).

### Connections of a Local Gateway

The Local serve units let the Gateway exchange IP traffic with `127.0.0.1` and `::1` only, so it
can't connect to another computer. They also hide the sockets of the host's DNS resolver, D-Bus,
container and snap services, which could look up a name or connect for it. This limits what a bug
or a hacked library in the Gateway can send out. It does not stop:

- a person with root on the host, who can change the unit;
- data handed to any other program on the host that listens on loopback or has a Unix socket of its
  own, for example a proxy;
- the browser and the web client's own server, which are other programs with their own units.

A daemon that is installed or restarted while the Gateway runs can make its socket visible again, so
restart the Gateway afterwards.

The units that run one setup command have no network at all and hide the same sockets.

Another computer can't connect to the Gateway directly. A reverse proxy or an SSH tunnel on the host
still lets it in.

systemd starts the unit without the address rule on a system that can't enforce it, so check the
host once. Use the address of another computer that serves HTTP:

```bash
systemctl show piglor-gateway.service -p IPAddressDeny -p IPAddressAllow
curl --noproxy '*' --max-time 5 http://<address>/
systemd-run --wait --pipe -p IPAddressDeny=any -p 'IPAddressAllow=127.0.0.1 ::1' \
  curl --noproxy '*' --max-time 5 http://<address>/
```

The first command shows that the installed unit has the rule. The first `curl` must answer. The
second runs under the same rule and must time out, with `curl` error 28; if it answers, the host
does not enforce the rule.

A Gateway that serves the public Prediction Ledger to other computers needs its own host or its own
unit, user and database, apart from the Gateway that holds your data. Its unit names an address of
the host, grants public reading and lets the readers in. As a drop-in on a host of its own, for
example:

```ini
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=
ExecStart=/usr/bin/piglor-gateway serve --profile gateway-mode-local-v1 --network-grant public-read-only 192.168.1.10:8080 /var/lib/pigloros/gateway.db
IPAddressAllow=192.168.1.0/24
```

Check `/health` there at that address, not at `127.0.0.1`.

The rule works in both directions, so that Gateway can also connect to those addresses. An empty
`IPAddressDeny=` line removes the rule: every computer can then read the Ledger, and the Gateway can
connect anywhere.

### Switch on resident keys

`switch-on` needs the Gateway stopped and the store's erasure identity, so Provision step 5 comes
first. It cannot be undone: from then on a start without `--require-local-erasure` is refused. On a
store that holds anything of value, do the [Serve](#serve) step and check `/health` before it, so
that a fault in the erasure setup shows while the Gateway still starts without it. A store prepared
from a new first start, as for a [measurement run](../../scripts/epf1_budgets/README.md), may
switch the keys on before Serve. Stop the Gateway and switch the keys on with the shipped script,
which runs `switch-on`, one of the [resident key commands](#resident-key-commands):

```bash
systemctl stop piglor-gateway.service
install -m 0755 piglor-gateway-resident-keys.sh /usr/local/sbin/piglor-gateway-resident-keys
piglor-gateway-resident-keys switch-on /var/lib/pigloros/gateway.db
```

If the Local Principal document has a `[consent]` table, record its [consents](#consents) now,
while the Gateway is still stopped. Make the Gateway's signing key, which goes straight into the
encrypted credential, and start the principal provisioning unit again:

```bash
head -c 32 /dev/urandom | systemd-creds encrypt --name=pigloros.gateway-revocation-signer \
  --with-key=host+tpm2 --tpm2-pcrs= - /etc/credstore.encrypted/pigloros.gateway-revocation-signer.cred
systemctl start piglor-gateway-local-principal-provision.service
```

Then start the Gateway:

```bash
systemctl start piglor-gateway.service
```

Check `/health` again.
[The operator's guide](../../docs/resident-keys-operator-guide.md#switching-keys-on) says what
`switch-on` writes, what to keep and how to set up the backup.

### Export signing key

The Gateway's export signing key is its own, with the owner `piglor-gateway`. Step 6 above registers
it in the store and prints its public key in the form `piglor-ledger verify --pubkey` takes:

```text
cGlnbG9yLWdhdGV3YXk/11/1=<64 hexadecimal digits>
```

Give that line to whoever checks your exports, apart from the exports themselves. The seed exists
only in the encrypted credential.

The erasure drop-ins pass `--require-export-signer`: `serve` then refuses to start when the
credential is missing, unreadable or not the store's active export key. `serve` never registers a
key for a database. Without the flag, `serve` loads no export key for a database: it still serves
exports, but their manifests say `unsigned` and a Replay of one ends `invalid-manifest`. A serve
that holds the key signs the export manifest on each read, and the web client saves that signature
as `signature.json` beside the members. A Gateway without a database file makes a key in memory,
which ends with the process.

To replace the key, make a new seed with the command of step 6, start the provision unit again (it
stops a running Gateway), then start the Gateway. The new key gets the next epoch and prints a new
line; the old key signs no more, but the store does not mark it destroyed. Running the unit again
with the same seed changes nothing. If the old key may be stolen, tell everyone who holds the old
public key to stop trusting it and have people download their exports again: nothing revokes it for
them.

### Reaching an Air-Gapped Gateway

The Air-Gapped unit has `PrivateNetwork=yes`: its `127.0.0.1:8080` exists only inside its network
namespace. An operator enters it with `nsenter`, as above. A client service joins it: give it
`PrivateNetwork=yes` and `JoinsNamespaceOf=piglor-gateway.service`, and tie it to the Gateway so
that it never starts in an empty namespace of its own. For example,
`/etc/systemd/system/pigloros-client.service`:

```ini
[Unit]
Description=Example client of the Air-Gapped Piglor Gateway
BindsTo=piglor-gateway.service
After=piglor-gateway.service
JoinsNamespaceOf=piglor-gateway.service

[Service]
Type=oneshot
DynamicUser=yes
PrivateNetwork=yes
ExecStart=/usr/bin/curl --fail --retry 30 --retry-delay 1 --retry-connrefused http://127.0.0.1:8080/health
```

After `systemctl daemon-reload`, `systemctl start pigloros-client.service` runs it, and its journal
holds the answer.

### Moving files to an Air-Gapped host

Use a small virtual disk with a file system both sides read, and carry only public files on it: the
[release bundle](#release-bundle) archive and its digest, the TPS1, the TOML documents and the ELB1 and ELB1S records. Never carry a
private key or a seed. On the computer the files come from, copy them to the disk, note their
SHA-256 values (`sha256sum`, or `Get-FileHash` in PowerShell) and detach the disk. Attach it to the
host, then:

```bash
lsblk -f                     # find the disk, for example /dev/sdb1
mkdir -p /mnt/transfer /root/import
mount -o ro,nosuid,nodev,noexec /dev/sdb1 /mnt/transfer
cp -r /mnt/transfer/. /root/import/
find /root/import -type f -exec sha256sum {} +    # compare with the noted values
umount /mnt/transfer
```

Detach the disk. To take the ELB1 off the host, mount it without `ro`
(`-o nosuid,nodev,noexec`), copy the file, compare the SHA-256 of both copies, unmount and detach.

## Release bundle

`scripts/package_gateway.py` assembles one folder, `pigloros-gateway-<version>`, from files that are
already built; CI does so for every run of the reference evaluator release job. It holds
`piglor-gateway` and its SBOM, the files of `deploy/systemd` as `systemd/`, `SHA256SUMS` over every
file, and `closure/`: the public contract, the conformance fixtures without the test trust keys, the
counterfactual failure policy, the list of built-in Plugins, the reference evaluator package with
its source archive, licences, notices, an SBOM of those files and `manifest.json`. Beside it are
`<folder>.tar.gz` and `<folder>.tar.gz.sha256`. `scripts/package_guides.py` puts the
[setup](../../docs/guides/setup-guide.md) and [use](../../docs/guides/user-guide.md) guides beside
them in an archive with its own digest, outside the closure.

To check a bundle before installing it:

```bash
sha256sum --check pigloros-gateway-<version>.tar.gz.sha256
tar -xzf pigloros-gateway-<version>.tar.gz
(cd pigloros-gateway-<version> && sha256sum --quiet --check SHA256SUMS)
pigloros-gateway-<version>/piglor-gateway verify-bundle pigloros-gateway-<version>/closure
```

These commands find a damaged copy. They do not prove who made the bundle: compare the closure
digest with the one your release states, from a source you trust.

To roll back, install the older bundle's program and closure together, never one without the other.
The older program may refuse the current database, after a release that changed the database version
or the Air-Gapped mode profile; restore the backup made before the upgrade. Never set the trust
state back. Nothing is fetched from a network.

## Resident key commands

`piglor-gateway resident-keys <command>` works on the resident key file
`/var/lib/pigloros/resident-keys.v1`; run without a command it lists them. Paths are absolute. How
to use them is in [the operator's guide](../../docs/resident-keys-operator-guide.md).

| Command | What it does |
|---|---|
| `switch-on <database>` | writes the first key file, or finishes an earlier run |
| `status` | reads the key file, or the running Gateway's status file |
| `show-second-place <database> <second-place>` | checks a directory without writing and prints the source and mount point found there |
| `set-up-backup <database> <recovery-public-key> <second-place> <source> <mount-point>` | adds a backup and sets up its second place |
| `add-second-place <database> <second-place> <source> <mount-point>` | sets up another directory, or a new disk |
| `enter-check-code <database> <check-code>` | proves the copy |
| `change-recovery-key <database> <recovery-public-key>` | seals later copies to another key |
| `confirm-database <database> [<unknown-keys>]` | destroys the handed-out keys that the database doesn't know |
| `start-again <database> [<unknown-keys>]` | writes a new key file that keeps the assigned keys of the present one |
| `start-again-without-old-file <database> [<recovery-public-key>] [unreadable]` | writes a new key file under a new file key |
| `restore <database> <second-place> <checking-key> <receipt\|none> [<kept-out-keys>\|unreadable]` | writes the key file from the copy at the second place |
| `make-recovery-key <public-key-file>` | on an offline machine: makes a key pair and shows the private key once |
| `open-copy <copy-file> <checking-key>` | on an offline machine: shows a copy's check code and no key |

A command of a host runs only under its own systemd unit,
`piglor-gateway-resident-keys-<command>.service`, which gives it the file key as the credential
`pigloros.resident-keys`; `switch-on`, `restore` and `start-again-without-old-file` take a new one
and may also find `pigloros.resident-keys.old`. The shipped script
[piglor-gateway-resident-keys.sh](../../deploy/systemd/piglor-gateway-resident-keys.sh) starts these
units with `systemd-run`, with the same sandbox for each, and makes and installs the credential. All
commands but `status` need the Gateway stopped. The offline commands need a terminal for their input
and output, and read the private recovery key with the echo off, as `restore` does.

`set-up-backup` and `add-second-place` refuse, before anything is written, unless the source and
mount point that they find are the ones given, so give them what `show-second-place` printed and
you recognised. Under `ReadWritePaths=` a unit may show the directory itself as the mount point, so
it is the source that identifies the disk. A serving Gateway is given the second place and the
credential as [Resident keys](#resident-keys) says.

A command exits with 0 when it is done, with 80 when it refuses without having changed anything,
with 81 when it finished an earlier, interrupted run and did not do what was asked, and with 1 for
every other failure. After 0 or 81 the script puts a new credential in place, after 80 it throws it
away, and after any other end, such as a panic or a signal, it keeps both.

## Provenance key commands

A Gateway that serves with `--require-local-erasure` connects to the inference service,
`piglor-inference`, when that service runs on the host, and asks it for the provenance keys of rooms
with model residents. While the service is away or refused, only those rooms are closed.

The service can't read the Gateway's database, so its script asks the Gateway's program:
`piglor-gateway provenance-keys <command>` prints what a command of the service needs, or records the
keys that starting again found lost. Run without a command it lists them. The operator runs them only
through the script; see [the provenance keys guide](../../docs/provenance-keys-operator-guide.md).

## Owner store deployment

A deployment with subject-data encryption runs the Gateway and `piglor-owner` as one OS user, the
one who holds the active local seat: the owner store admits only its owner's user, and the security
key is reachable only from that seat. A headless host with no such user is not supported, and no
udev rule is shipped.

These units do not work yet. `install-owner-store` and `serve --owner-store` exist only in
`test-support` builds on Linux; a deployable build prints the usage for `install-owner-store` and
exits 0.

The units are in [`deploy/systemd/owner-store`](../../deploy/systemd/owner-store):

| Order | Unit | Does |
| --- | --- | --- |
| 1 | [`piglor-gateway-owner-store-bootstrap.service`](../../deploy/systemd/owner-store/piglor-gateway-owner-store-bootstrap.service) | An ordinary `serve`, which creates the store and binds its [execution mode](#execution-mode) |
| 2 | [`piglor-gateway-local-principal-provision.service`](../../deploy/systemd/owner-store/piglor-gateway-local-principal-provision.service) | Provisions the Local Principal |
| 3 | [`piglor-gateway-owner-store-install.service`](../../deploy/systemd/owner-store/piglor-gateway-owner-store-install.service) | Installs the owner store |
| 4 | [`piglor-gateway.service`](../../deploy/systemd/owner-store/piglor-gateway.service) | Serves the owner store |

The second and fourth keep the names of the units in `deploy/systemd`, because each command accepts
only the credential directory of its unit's name. A host installs one set, never both.

Replace `<operator>` and `<operator group>` with the user and group, install the four units in
`/etc/systemd/system`, and encrypt the two credentials, `pigloros.local-principal` (see
[Local Principal](#local-principal)) and `pigloros.gateway-revocation-signer` (32 random bytes, an
Ed25519 seed), into `/etc/credstore.encrypted` as shown there. Then, in this order, because an
installed store refuses an ordinary open:

1. `systemctl start piglor-gateway-owner-store-bootstrap.service`, then wait until
   `curl http://127.0.0.1:8080/health` answers `200`: the unit counts as started before `serve` has
   created and bound the store.
2. `systemctl start piglor-gateway-local-principal-provision.service`, which stops the bootstrap
   unit.
3. Start the bootstrap unit again, wait for `/health` again and, as the subject, create the
   subject's one root Timeline with `POST /v1/timelines`; the owner commands need exactly one, and only a provisioned store accepts
   the request.
4. `systemctl start piglor-gateway-owner-store-install.service`, which stops the bootstrap unit.
5. `systemctl enable --now piglor-gateway.service`

`piglor-owner` then runs in the operator's own login session, from a terminal, with the store path
as its argument. The store and the credentials are not isolated from the operator's other
processes: every process of that user, the rest of the desktop session included, can read the store
files and, while a unit runs, its credentials, the revocation signer seed among them. The
deployment trusts all of them.

## HTTP API

Read the [contract guide](../../contracts/gateway/v1/README.md) first: it is the client
documentation for the description, schemas and their `$id`s, the problem registry, media types,
`Idempotency-Key`, cursors, the compatibility window and version negotiation.
`scripts/check_gateway_contract.py` fails CI when the description, the golden examples, the
served responses recorded by the gateway-client-conformance fixtures, or the frozen v1 baseline
disagree. The table below summarizes the served routes; the contract wins. `/` and `/ledger`
are HTML conveniences outside the JSON contract.

| Method | Path |
|--------|------|
| `GET` | `/health` |
| `GET` | `/` |
| `GET` | `/ledger` |
| `GET` | `/v1/ledger` |
| `POST` | `/v1/ledger/predictions` |
| `POST` | `/v1/timelines` |
| `GET` | `/v1/timelines/{timeline_id}/events` |
| `POST` | `/v1/timelines/{timeline_id}/actions` |
| `POST` | `/v1/timelines/{timeline_id}/signals` |
| `GET` | `/v1/session` |
| `POST` | `/v1/scenario-rooms` |
| `POST` | `/v1/scenario-rooms/{room_id}/revisions` |
| `GET` | `/v1/scenario-rooms/{room_id}/revisions/{revision}` |
| `POST` | `/v1/me/consent-revocations` |
| `POST` | `/v1/me/erasures` |
| `GET` | `/v1/me/erasures/{erasure_id}` |
| `POST` | `/v1/me/exports` |
| `GET` | `/v1/me/exports/{export_id}` |
| `GET` | `/v1/me/exports/{export_id}/members/{member_index}` |
| `POST` | `/v1/preferences` |
| `GET` | `/v1/preferences/{preference_id}/revisions/{revision}` |
| `POST` | `/v1/option-specs` |
| `GET` | `/v1/option-specs/{option_spec_id}/revisions/{revision}` |
| `POST` | `/v1/decision-previews` |
| `GET` | `/v1/decision-previews/{preview_id}` |
| `GET` | `/v1/decision-previews/{preview_id}/evidence` |
| `POST` | `/v1/decision-previews/{preview_id}/actions` |
| `POST` | `/v1/decision-previews/{preview_id}/forks` |
| `GET` | `/v1/forks/{fork_id}` |
| `POST` | `/v1/decision-previews/{preview_id}/ensembles` |
| `GET` | `/v1/ensembles/{ensemble_id}` |
| `GET` | `/v1/ensembles/{ensemble_id}/result` |
| `POST` | `/v1/bridges/owntracks` (when enabled) |

The four public routes are `/`, `/ledger`, `/health`, and `GET /v1/ledger`. The remaining routes
are registered on the loopback router. Protected routes require the matching Local Principal grant.
The optional OwnTracks route requires its paired enrollment credential.

- **Actions:** `event_type` defaults to `world.action.v1`; `capability` must be exactly `world.action.v1.submit`. Legacy `world.action` and `world.action.submit` are unsupported. The JSON payload requires `actor_entity_id`, `body_entity_id`, `action_kind` (`impulse` or `target_velocity`), `params` (exactly two JSON float numbers ordered X, Z, in metres per second), `action_scope` (0), `catalogue_version`, and `tick`. Unknown payload fields, integers, strings, extra components, nonfinite values, and binary32 overflow are rejected. The Gateway rounds each finite source to binary32 before storing the shortest exact canonical CBOR float encoding; raw proposed actions must already contain that normalized pair. `impulse` adds the pair to horizontal velocity, while `target_velocity` sets it; vertical Y velocity is unchanged, and position advances over the pinned timestep. The pair is never rounded at the 100 mm position/sensor floor. The WAC1 array remains bounded to 4,096 bytes. A host-bound Gateway authorizer must allow the Principal/entity operation at the current authority fence before any domain approval; the World approver then checks actor identity, the known body ID, and the pinned actuator catalogue, and its approved draft stays tentative. The Gateway commits it only through atomic host admission: inside one host-owned store command it rechecks authorization, persists the Principal's authority chain, and the store compares that chain, the erasure generation, the observed Logical Head, and the remaining Event budget at its commit serialization point. The response is the committed Event named by the authoritative admission receipt. Every action carries an `Idempotency-Key` header of 1 to 128 visible ASCII characters; without one it is `400` `invalid-request`. An exact retry under the same key returns `200` with the original committed Event without re-running approval, a different request under the same key is `409` `idempotency-conflict`, and an action whose observed head moved is `409` `append-conflict`; a rejected action is never retried by the Gateway. An unprovisioned Gateway fails closed with `401`. An authorized action also fails closed when no matching execution profile is installed.
- **Projection stays empty:** at first launch the Projection stays empty after a Simulated Action. The action is recorded in the factual Timeline, but no route appends a World observation, so `getProjection` answers an empty page.
- **Signals:** convenience wrapper for `society.signal` (see `plugins/society`).
- **Polling:** `limit` defaults to and may not exceed 100. `from_seq` is inclusive and starts a fresh read. `next_from_seq` is `null` only when the Timeline is exhausted; otherwise it is the inclusive sequence of the first omitted Event. A host-owned Gateway also returns `next_cursor`, which binds that sequence, Timeline, and installed erasure inventory generation. Continue a page with `?cursor=<next_cursor>`; a generation change rejects the cursor with `409` `append-conflict`, so restart from a fresh `from_seq`. `cursor` and `from_seq` cannot appear together. Continue polling until the response reports exhaustion.
- **Response budget:** each polling response is at most 1 MiB. The Gateway may return fewer than `limit` Events to stay within that budget. Polling uses the store's bounded-read seam and requests exactly `limit + 1` candidates so the first omitted Event becomes the cursor. The internal read byte bound covers all selected candidates at their per-field maxima; the separate wire-size check trims the page to 1 MiB. The memory adapter derives Fork-segment lengths from Timeline heads and seeks directly into contiguous per-Timeline Event vectors. SQLite derives the same segment ranges from indexed Timeline metadata and uses `(timeline_id, seq)` primary-key range predicates with `LIMIT` in both phases: it first selects only `seq`, `typeof(payload)`, `length(CAST(payload AS BLOB))`, and `length(CAST(event_type AS BLOB))`, validates them, and only then fetches at most the same bounded number of full Events in the same snapshot transaction. Neither adapter scans preceding Event history for a late cursor. SQLite files must use UTF-8 encoding, Event sequences must be contiguous from 1 through `timelines.head_seq`, and offline imports must preserve payloads with SQLite `BLOB` storage class. Existing SQLite files are sequence-validated once when opened; supported import APIs validate committed batches as they arrive. Opening UTF-16 or non-contiguous databases, or polling non-BLOB payload rows, fails closed with an actionable store error. Direct SQL mutation that bypasses `EventStore` while the database is open is outside the supported write boundary. Stored payloads over 256 KiB or imported `event_type` values over 64 KiB return a deterministic `413` `resource-limit-exceeded` problem. The metadata ceiling reserves at most 384 KiB for worst-case JSON escaping; together with the maximum payload's 512 KiB hex form and fixed Event fields this fits the 1 MiB envelope. The exact response-size check still handles decoded payload expansion. For Gateway-authored Events, admission serializes an exact `EventView`-equivalent envelope with worst-case sequence and cursor widths.
- **Fork traversal bound:** one poll traverses at most 64 parent links. Imported deeper chains and corrupt ancestry cycles fail with a `413` problem before an unbounded ancestry collection can grow. The bound does not change shallow Fork pagination, including Timelines exposing 10,001 logical Events.
- **Timeline bound:** one Gateway process accepts at most 64 **root** Timelines. Forks, identity-preserving imported children and the host Timelines (the Consent Timeline, the Local Principal's authority Timeline and the Erasure Host Timeline) do not consume root capacity. Quota checks use a bounded scalar store seam that stops at quota + 1 and never lists or clones Timeline metadata.
- **Owner:** `POST /v1/timelines` records the actor its decision admitted as the owner of the new root, so a Local erasure of that actor selects the root and the Forks that inherit its owner; an unprotected composition creates an unowned root. A Scenario Room's Timeline is owned by the entity that made it, so an erasure of that entity reaches it.
- **Encrypted history:** on an SQLite store, every Event of a Timeline that an entity owns is stored encrypted under a key of that entity; clients send and receive clear payloads. A database without a resident key file answers `409` `incompatible-profile` to every request that would write such an Event or create such a Timeline, and a client writes only to a Timeline that has an owner. The name a client gives a new Timeline is in the answer and is not stored.
- **Prediction Ledger:** `LEDGER_WRITE=1` enables `POST /v1/ledger/predictions`. The Ledger is not encrypted: it exists to be public. An entry is public, and it can't be taken back.
- **Subject exports:** `POST /v1/me/exports` admits one export of the acting subject's own data, `GET /v1/me/exports/{export_id}` pages its members and `GET /v1/me/exports/{export_id}/members/{member_index}` answers one member's canonical CBOR (`application/cbor`). `export.create` is governed by a consent that lists the data category `export` with purpose `operation` and `export_permitted`; `export.read` is consent-exempt; `export.member.read` re-checks the consent the export was created under. An export is pinned at creation to the Timelines the subject owns (Fork descendants included) with their heads and, when `include` lists `revisions`, to the subject's Preference and OptionSpec revisions; the claim is one `export.request.v1` Event on the host Timeline `exports`, and every read rebuilds the members of that cut, so an erasure shows as a weaker member state on a later read. Builds share one store-wide slot (a second concurrent build is a retryable `429`), run in short store commands under an eight-second deadline (`504` past it), with other requests served between them, and are bounded by 8 per minute per Principal, 1,024 per store and the export byte limits. An item that is erased, hidden or restored while its export builds is a retryable `503`. The first export of a store publishes a new inventory generation, so outstanding Event cursors then answer `409` `append-conflict`. An `include` of `revisions` pins every Preference and OptionSpec revision of the subject at creation; an erased revision is a structural-only tombstone member. See `contracts/gateway/v1/README.md`, section *Subject exports*.
- **Forks and ensembles:** the five routes are registered on Linux, where the counterfactual executor exists. A release composition admits and runs them when it serves with `--require-local-erasure`, was started with [`--allow-positive-registration`](#positive-registration) over an installed live profile and has the requested `deterministic-*` profile installed. With Local erasure but without the rest, a fresh create is `409` `incompatible-profile` and claims nothing; without `--require-local-erasure` it is `503` `temporarily-unavailable`. An Ensemble's result is written once every member has ended, before the claim is terminal; without the composition that runs claims, an Ensemble with a completed member waits for it. See `contracts/gateway/v1/README.md`, section *Forks, ensembles and Replays*.
- **Preview evidence:** `GET /v1/decision-previews/{preview_id}/evidence` is registered on Linux. It needs `preview-evidence.read`, with `ensemble_id` also `ensemble.read`, and is built on every read and stored nowhere. One read of the current trust policy judges the profile of the preview or ensemble: one it no longer admits reads as not installed. The active registration and the live profile, which gate new Forks, change nothing. See `contracts/gateway/v1/README.md`, section *Preview evidence*.
- **Host Timelines:** no client route reads, appends to or acts on a host Timeline, and a local Fork admission naming one as its parent is refused exactly as for a parent the store does not hold (`404 not-found-or-unavailable` on HTTP, code 4 on the Fork-admission socket).
- **Event bound:** each Timeline accepts at most 10,000 **owned** Events. A Fork's inherited parent Events remain readable but do not consume its own ceiling. This bounds incremental storage per Timeline without discouraging Forks.
- **Errors:** every failure, including malformed JSON bodies, unknown paths and unserved methods (`405`), is an RFC 9457 `application/problem+json` body whose `code` is one of the closed families of `problem-types.json` (see the [contract guide](../../contracts/gateway/v1/README.md#problems)). A path under another API major such as `/v2/...` is `400` `unsupported-version`; any other unrouted path is `404` `not-found-or-unavailable`. `detail` wording is not part of the contract.
- **Body limit:** 1 MiB (`MAX_HTTP_BODY_BYTES`); returns a `413` `resource-limit-exceeded` problem when exceeded.
- **Public listener:** on a non-loopback bind, only the four public Ledger routes
  above are registered. All Timeline and prediction-registration routes return the `404`
  `not-found-or-unavailable` problem.

Rust callers should start with `Gateway::read_events_page` (or
`Gateway::read_events_page_authorized`) and pass `EventPage::next_cursor` to
`Gateway::read_events_page_after` (or the authorized counterpart). The opaque
cursor binds its Timeline and, on a host-owned Gateway, its inventory generation;
continuation after a generation change returns `StaleEventCursor`.
`next_from_seq` is a sequence position for a separate fresh read, not a
generation-bound continuation. `read_events_from` succeeds only when the result
fits in one bounded page and returns an explicit error instead of silently
truncating a longer Timeline.

### EventView

Poll and append responses return:

```json
{
  "id": "<event ulid>",
  "entity": "<entity ulid>",
  "event_type": "world.action.v1",
  "seq": 1,
  "payload": [[87, 65, 67, 49], 1, ["<16 actor bytes>"], ["<16 body bytes>"], "impulse", [130, 249, 60, 0, 249, 0, 0], 0, 1, 1],
  "payload_hex": "894457414331..."
}
```

- **`payload`:** decoded JSON when the stored CBOR round-trips as JSON. Versioned actions expose the WAC1 array; byte strings become arrays of bytes. The actor/body placeholders above represent 16 bytes each.
- **`payload_hex`:** canonical stored bytes as lowercase hex — use when you need the exact CBOR blob.

## Logs and metrics

`serve` writes content-free lines to standard error, one per refused or failed
request and per successful `POST` (but not a successful OwnTracks one), one when
a background task changes state, and the line `event=panic` for a panic. A line
holds only fixed names, numbers and a keyed digest of the first identifier in
the path, under a key drawn at each start.

```text
piglor-gateway v=1 event=request req=17 method=POST route=/v1/preferences status=409 code=incompatible-profile took=le_50ms res=none
piglor-gateway v=1 event=task task=receipt-maintenance state=failed count=0
```

Every 60 seconds and at a clean stop it replaces
`/run/pigloros/gateway.metrics.v1` (mode 0600) with its counters, gauges and
histograms in Prometheus text. A full or failing sink drops and counts; it never delays a
request.

The receipt maintenance is shown by the `piglor_receipt_maintenance_*` series:
the worker's state, the phase and error class of its last pass, the purge calls,
batches and receipts of every pass, whether more may remain, whether action
admission is released, and the age of the last good pass in whole minutes.

`piglor_erasures_unfinished` counts the erasures that the erasure driver's last
complete look left unfinished. While one of them has a freeze time,
`piglor_erasure_oldest_age_seconds` is the age of the oldest when the file was
written, in whole minutes. Both are missing until the first complete look after
a start, and always without `--require-local-erasure`. A look that fails keeps
the last count and freeze time, so the age goes on rising. A partial failure
with no retry left isn't counted, and neither is an erasure to be repeated that
the database doesn't hold; `resident-keys status` prints the number still to be
repeated.

The Local and Air-Gapped serve units keep these lines in a journal of the
Gateway's own, which `journald@pigloros.conf` bounds to about a week and 64 MiB.
Read it with `journalctl --namespace=pigloros`, and the metrics, as root, with
`cat /run/pigloros/gateway.metrics.v1`; the file is gone when the service stops.
Without `/run/pigloros`, as in the owner store or a start by hand, there is one
`metrics-file` line and no file.

## Release execution profile table

A release build can compile the six EPF1 release rows into the binary. Set
`PIGLOROS_RELEASE_TABLE_DIR` to an absolute directory outside the source tree. It holds
`release-table.json`, six EPF1 files, six dossiers and a copy of the failure-policy document.
Without the variable the table is empty. With it, the build checks the input and stops at the
first broken rule. `serve` [installs](#installed-execution-profiles) the `replay-v1` and
`deterministic-*` rows of its scope. Replays are admitted only under an installed `replay-v1`
row, and Forks and ensembles under an installed `deterministic-*` row.

The manifest refuses unknown fields. All hexadecimal values are lower case.

```json
{
  "source_tree_id": "<40 hex: Git tree of the reviewed commit>",
  "local_anchor": {
    "policy_id": "<trust policy ID>",
    "operator_public_key": "<64 hex>",
    "genesis_tps1_digest": "<64 hex>"
  },
  "air_gapped_anchor": {
    "policy_id": "<trust policy ID>",
    "operator_public_key": "<64 hex, not the Local key>",
    "genesis_tps1_digest": "<64 hex>"
  },
  "failure_policy": {
    "file": "counterfactual-failure-policy.md",
    "path": "docs/counterfactual-failure-policy.md",
    "git_mode": "100644"
  },
  "rows": [
    {
      "profile_id": "live-local-v1",
      "scope": "local",
      "epf1": "live-local.epf1",
      "dossier": "live-local.md",
      "epf1_blake3": "<optional 64 hex>",
      "dossier_blake3": "<optional 64 hex>"
    }
  ]
}
```

`rows` lists `live-local-v1` (`local`), `live-air-gapped-v1` (`air-gapped`), `replay-v1` once per
scope, `deterministic-local-v1` (`local`) and `deterministic-air-gapped-v1` (`air-gapped`). The
two `replay-v1` EPF1 files are byte-identical. Every file name is a plain name of a regular file in
the directory, not a symlink. The manifest is at most 64 KiB and each other file at most 1 MiB. The
build computes every digest itself; a digest stated in the manifest must equal it.

A dossier is a UTF-8 document with LF line endings. It holds exactly one block like the one below,
fences at the start of a line, and names `pigloros-release-row` nowhere else:

````markdown
```pigloros-release-row
{
  "profile_id": "deterministic-local-v1",
  "scope": "local",
  "signing_key_id": "deployment-operator",
  "signing_root_version": 1,
  "operator_public_key": "<the key of the scope's anchor>",
  "failure_policy": {
    "path": "docs/counterfactual-failure-policy.md",
    "git_blob_id": "<40 hex>",
    "blake3": "<64 hex>"
  }
}
```
````

Only the two deterministic dossiers carry `failure_policy`. The build also applies the table rules
of the profiles, refuses a budget above its compiled hard cap, and refuses an EPF1 record that
equals one of the repository's Draft test profiles. It does not read Git, so before a release build
check the tree and blob IDs, and that each deterministic EPF1 names the reviewed tree's Driver order:

```bash
python3 scripts/check_release_table_tree.py --input "$PIGLOROS_RELEASE_TABLE_DIR" --commit <reviewed commit>
```

It also refuses an EPF1 marked as a provisional measurement record. Only the input of a
measurement build, which approves nothing, is checked with `--measurement`.

### Making the release input

`scripts/make_release_table.py` writes the whole directory. It takes every value from an input or
from the reviewed source tree, so it refuses, by name, any value that is missing or that disagrees
with another input or with the tree, and a refused run leaves no directory. The same inputs give
the same bytes. All inputs are public; it reads no private key. It needs Python 3.11 or newer.

1. The reviewed profile values and claim texts are
   [`deploy/release-table/claims.json`](../../deploy/release-table/claims.json) of the reviewed
   commit; `python3 scripts/make_release_table.py template` prints its shape. Claims that hold for
   all six rows are under `claims.shared`, and each row states the others under `claims.rows`. A
   `null`, a `TBD` or a stand-in value is refused. These values are still `null`, so `generate`
   names them and writes nothing until a reviewed change states them: `air_gapped.clock_source`
   and `budgets_page.sha256`. `parity_suite` names the files of the
   [release parity program](../../scripts/epf1_parity/README.md); others are refused.
2. On each host, with the final unit and drop-ins installed, collect its facts. The hosts are the
   release VMs; the accepted texts do not approve bare hardware yet, though the script also runs
   there. It uses the Python standard library only, so it can be copied to the host alone. It
   changes nothing; the Air-Gapped Gateway must be running.

   ```bash
   sudo python3 collect_host_facts.py local >facts-local.json            # on the Local VM
   sudo python3 collect_host_facts.py air-gapped >facts-air-gapped.json  # on the Air-Gapped VM
   ```

   An exit status of 1 names each fact that could not be read. Read both files before use: the
   dossiers hold them, with the host name and the installed unit and drop-in text.
   `python3 collect_host_facts.py compare <first> <second>` shows whether a host still is what it
   was: it names each difference and exits with 1 if there is one. It does not compare the time of
   collection, nor `NTPSynchronized` of the clock fact, which changes with no change of
   configuration, after a boot or on a host without a time source.

3. Write the Air-Gapped bundle closure, which the table names. `--notices` is the
   `third-party-notices` artifact of the reviewed commit and `--evaluator` the folder that
   `scripts/package-reference-evaluator.sh` writes:

   ```bash
   python3 scripts/release_build.py closure --notices <notices> --evaluator <evaluator> \
     --output /var/tmp/closure
   ```

4. Generate from a checkout of the reviewed commit, with no changed file and no untracked file
   under `scripts/`:

   ```bash
   cargo build -p pos-conformance --locked --example release_table_rows
   python3 scripts/make_release_table.py generate \
     --ceilings ceilings.json \
     --facts-local facts-local.json \
     --facts-air-gapped facts-air-gapped.json \
     --release-trust-local release-trust-local.toml \
     --release-trust-air-gapped release-trust-airgap.toml \
     --closure-manifest /var/tmp/closure/manifest.json \
     --source-tree "$(git rev-parse 'HEAD^{tree}')" \
     --row-writer target/debug/examples/release_table_rows \
     --output /var/tmp/release-table
   ```

`ceilings.json` is what `epf1_budget_tool.py summarize` printed for the preliminary runs made with
`--origin release-host` ([EPF1 budgets](../../scripts/epf1_budgets/README.md)); runs of CI choose no
ceiling. The two `release-trust` files are the [release anchors](#local-erasure-authority) the two
hosts install, each with its own operator key, and `manifest.json` is that of the release's
Air-Gapped closure. The script computes
the digests of the release parity program's files from the tree, at the paths the claims name.
Before it writes the output, it checks the result with the rules of the release build and with
`check_release_table_tree.py`. It prints the BLAKE3 of each file for review. Keep the output out of
Git.

`target/debug/examples/release_table_rows show /var/tmp/release-table` loads a table by the same
rules and prints the semantic version and profile digest of each row's EPF1.

### Building the release

```bash
python3 scripts/release_build.py build --table /var/tmp/release-table --closure /var/tmp/closure \
  --notices <notices> --evaluator <evaluator> --output /var/tmp/release
```

It checks the checkout and the table, refuses a table that names another closure, removes the
program of an earlier build, builds `piglor-gateway` with the table by the commands of the CI
release job, refuses a program that does not hold the table's records, packages the
[release bundle](#release-bundle), refuses one whose closure differs from the first pass and runs
`verify-bundle`. The checkout must have no changed file and no untracked file that a `.gitignore`
of the tree does not name. `/var/tmp/release` holds the bundle, its archive, the archive's digest
and `provenance.json`: the commit and tree, the output of the table check, the lock file and
`.cargo/config.toml` digests, the toolchain, the host, the commands and the digests of the table,
the closure, the program and the archive. Nothing signs that file, and nothing has shown that two
builds give the same bytes.

## Architecture

```
HTTP (axum) → Gateway → EventStore (Memory | SQLite)
                      → in-process event notifications
```

This crate is a **store façade**, not a full `pos-runtime` host. Poll returns Events already appended to a bundled memory or SQLite store, including imported Events. Count, payload, metadata, Fork-depth, and response bounds apply regardless of Event origin. Custom `EventStore` adapters must implement the bounded-read and bounded root-count capabilities; safe defaults refuse Gateway operations instead of falling back to allocating reads or lists. When a `GatewayAuthorization` is configured, timeline reads require the host-provided actor context and are rechecked under the same authority fence used by action admission; no adapter credential or bearer value enters the Timeline.

### SQLite and host ownership

One erasure host owns the verified inventory generation used by its Gateway
routes. Its `EventStore` adapter serializes writes with immediate SQLite
transactions and a bounded busy timeout, and enforces Gateway ceilings
atomically. A separate process can advance the same SQLite file, but an
already-open host then rejects protected reads and writes rather than using a
stale inventory. Stop and restart that host to recover the complete committed
inventory before serving routes again. Concurrent Gateway and experiment
commands require the same host command stream, not two independently opened
hosts. Arbitrary SQL mutation that bypasses `EventStore` remains unsupported.
Imported Events remain safely bounded on read.

An external client does not reuse the 10,000-owned-Event ceiling as
a logical read limit: Forks may expose inherited plus owned Events beyond that
number. It follows monotonic cursors to exhaustion, caps every response at 1 MiB,
and caps cumulative response bytes at 64 MiB.

**Live bus:** `subscribe()` may return `Lagged` if a client falls behind; resync via event poll — the store is authoritative.

## Not served by the Gateway

- `GET /v1/timelines/:id/stream` (WebSocket)
- Passkey or external account authentication
- TLS, rate limits, multi-tenant hosting

## Local Fork admission

Local Fork admission is an optional Linux systemd deployment: a private Unix
socket beside HTTP. The shipped serve units do not start it. To add it, install
the [drop-in](../../deploy/systemd/drop-ins/local-fork-admission.conf) as
`/etc/systemd/system/piglor-gateway.service.d/local-fork-admission.conf`. It
loads three credentials and passes
`--require-local-fork-authority`. It serves the Local profile: on an Air-Gapped
host, change the profile in its `ExecStart` and add
`--bundle /usr/share/pigloros/closure`. To serve the Local erasure
authority too, see [Serving with the Local erasure authority](#serving-with-the-local-erasure-authority).
The unit, never a shell argument, selects the fixed socket pathname and
credential directory. The binary requires `CREDENTIALS_DIRECTORY` to be the
exact unit directory, so direct invocation fails before it opens the authority
database. PiglorOS ships no command that creates FACR1, FAHK1 or FCP1.

For Fork admission the managed service has three separate encrypted systemd credentials:
`pigloros.fork-admission-auth` (FACR1),
`pigloros.fork-admission-host-signer` (FAHK1), and
`pigloros.fork-classifier-profile` (FCP1). The
one-shot provisioner reads only FACR1 and FAHK1.

Every unit that loads a credential is supported on systemd 255 or newer on
Linux 6.4 or newer. The Gateway checks the credential directory, not versions:
where systemd mounts ramfs for credentials, which has no ACLs, it refuses that
directory at startup.

Create separate envelopes; `host+tpm2` is the production default:

```bash
systemd-creds encrypt --name=pigloros.fork-admission-auth \
  --with-key=host+tpm2 --tpm2-pcrs= FACR1.cbor pigloros.fork-admission-auth.cred
systemd-creds encrypt --name=pigloros.fork-admission-host-signer \
  --with-key=host+tpm2 --tpm2-pcrs= FAHK1.cbor pigloros.fork-admission-host-signer.cred
install -o root -g root -m 0600 pigloros.fork-admission-auth.cred \
  /etc/credstore.encrypted/pigloros.fork-admission-auth.cred
install -o root -g root -m 0600 pigloros.fork-admission-host-signer.cred \
  /etc/credstore.encrypted/pigloros.fork-admission-host-signer.cred
```

Do not use `LoadCredential=`, `SetCredential=`, null-key encryption,
environment variables, command-line credential bytes, or one envelope for both
names. Create and destroy each plaintext separately in a root-only,
non-swappable staging location; verify its same-name decrypt before activation.

The service runs as `pigloros:pigloros`, and its runtime directory is
`/run/pigloros` with mode `0750`. With the drop-in, its socket is
`/run/pigloros/fork-admission.sock` with mode `0660`. Group access only reaches
the pathname: `SO_PEERCRED` rejects a UID absent from FACR1 before it reads a
FAL1 frame. Both units use `PrivateMounts=yes`. The Gateway keeps its
loopback HTTP listener reachable and limits sockets with
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`; the one-shot provisioner
also uses `PrivateNetwork=yes` and starts no listener, router, Plugin, or
background task.

Before provisioning, store independent offline encrypted backups of the exact
FACR1 and FAHK1 values under a separately controlled recovery key. Record each
credential name and SHA-256 in the deployment inventory. Keep the FAHK1 backup
separate from the authority database backup. With `host+tpm2`, retain the
original TPM2 and `/var/lib/systemd/credential.secret` for online envelope
recovery.

To restore, decrypt both offline backups separately in root-only non-swappable
staging, verify the recorded SHA-256 values and unequal seeds, re-encrypt each
under its exact credential name, install both root-owned `0600` envelopes, and
destroy the plaintext staging files. An initialized authority store is never
rebound: if either exact value cannot be restored, it remains unavailable.

Provision only through the installed disabled one-shot unit while the Gateway
service is stopped, then install the drop-in and start the managed service:

```bash
systemctl start piglor-gateway-fork-admission-provision.service
mkdir -p /etc/systemd/system/piglor-gateway.service.d
install -o root -g root -m 0644 drop-ins/local-fork-admission.conf \
  /etc/systemd/system/piglor-gateway.service.d/local-fork-admission.conf
systemctl daemon-reload
systemctl enable --now piglor-gateway.service
```

The provision unit fails before database open for a direct shell invocation,
wrong credential directory, or extra, missing, or swapped credential. It also
fails if authority state already exists. The listener requires a complete
bounded FAL1 request ending in EOF and exposes no append-permit or public
permit-issuance path.

The HTTP routes and the listener share the one erasure host of the database:
the process opens exactly one read-write adapter, owned
by the Gateway's store executor, so listener writes never make HTTP protected
operations fail with `503`. Managed startup fails closed in this order:
validation of the three managed credentials (FACR1, FAHK1, and the FCP1
classifier profile below), host recovery with a verified inventory (the binary
composes only the closed erasure authority, so a store with any erasure request
does not start), the read-only FCP1 preflight and the FAO1 open proof on the
host's adapter, private FRP1 journal reconciliation, the executor, then the TCP
listener and, last, the Unix socket.
Shutdown stops TCP, then the listener (an in-flight request finishes), then
drains the executor. A new admitted Fork runs inside the host's erasure
topology transition and returns code 0 only after the successor inventory is
published; while the host is not Ready it fails closed with code 5. A saturated
executor or a lost reply answers code 6, and an exact retry recovers a
committed result through FRP1. Code 8 answers a
Bind or Fork whose store binding another process changed: the FAC1 committed
nothing, the Gateway stops serving and exits nonzero, and the client retries
against the restarted Gateway.

### Fork classifier profile (FCP1)

FCP1 selects the classifier source for locally admitted Forks. Its plaintext
is one deterministic-CBOR array `["FCP1", 1,
"piglor-gateway.local-fork-classifier/v1", [1*4 FCS1]]` of at most 786,688
bytes. Each row is the exact canonical FCS1 for one room revision descriptor
hash, carries that fixed registrar identifier, and rows are strictly
increasing by descriptor hash. It holds route identifiers and schema digests
only, never keys, payloads, or subject data. Record its activation digest,
`BLAKE3("pigloros/fork-classifier-profile/v1" || FCP1 bytes)`, with its
SHA-256 in the deployment inventory.

Encrypt it like the key credentials, from its own root-only non-swappable
staging file, verify its same-name decrypt byte-for-byte, and destroy the
plaintext before service start:

```bash
systemd-creds encrypt --name=pigloros.fork-classifier-profile \
  --with-key=host+tpm2 --tpm2-pcrs= FCP1.cbor pigloros.fork-classifier-profile.cred
install -o root -g root -m 0600 pigloros.fork-classifier-profile.cred \
  /etc/credstore.encrypted/pigloros.fork-classifier-profile.cred
```

Startup order is fixed: the three exact credential
files, FACR1/FAHK1, and the strict FCP1 decode are checked before the database
opens; after the erasure host opens, a read-only preflight on its adapter
requires every durable FCS1 to equal one FCP1 row byte-for-byte, before the
FAH1 open proof; then the delivery journal is reconciled, the session's
permit issuer and the immutable profile move into the store executor's private
Fork-admission slot, and only then are the sockets bound. At each Fork commit
or same-operation recovery, the executor registers the FCS1 row that the
durable FAR1 selects before the result is released. A missing, fourth,
renamed, unreadable, malformed, or oversized credential, a durable FCS1 for
another registrar, or an absent or changed row fails startup before the
listener exists and writes no authority record. A committed Fork whose
descriptor has no row stays retryable (code 6) and never falls back to another
table.

To activate or change FCP1 on an existing database: stop
`piglor-gateway.service`; back up the exact database file and all three
ciphertext files together; install the reviewed binary, unit, drop-in, and new FCP1
envelope; run `systemctl daemon-reload`; and start the service once. A new
profile may add rows for new descriptor hashes, but every previously
registered row must stay byte-identical; changing a table needs a new room
revision descriptor hash. Keep the FCP1 recovery copy in the deployment
inventory apart from the database backup.

To restore, restore the database and the matching three-credential set as one
release while the service is stopped. Before any new classifier registration
or classified append, rollback may restore the prior binary, unit, database,
and credentials. After one exists, rollback can only stop the new activation:
an older binary must not reopen the listener, and committed FCS1, FCT1, FCR1,
and FOP1 records are never rewritten. Replay verifies those durable records
without FCP1.
