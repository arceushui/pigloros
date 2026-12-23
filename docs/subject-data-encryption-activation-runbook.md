# SubjectDataEncryption activation runbook (Linux)

This runbook covers the operator steps for the two-process owner store profile and the
records that activation needs. It describes the checked-in source. It does not activate
anything.

**Status: not activated.** Until the activation change (Redmine #1619) removes the gate,
`install-owner-store`, `serve --owner-store`, `migrate-mode --owner-store`,
`provision-local-principal --owner-store` and `piglor-owner` on Linux exist only in a build with
the `test-support` Cargo feature. The other Gateway commands used here (`serve` and
`provision-local-principal`, both without `--owner-store`) do not need it. `test-support`
builds are not deployable
(`scripts/check_test_support_features.py`). Use them only with a throwaway test store.

## 1. Activation conditions

| Condition | Where it stands |
| --- | --- |
| Real security key test (Linux PRF proof, ADR-097 section 5; ADR-110 amendment E20) | Not recorded. Run [section 8](#8-real-security-key-test) |
| Store cache audit (every in-memory cache of the SQLite adapter is safe with a second writer, or is invalidated per transaction) | Recorded in [the E15 cache audit](evidence/e15-sqlite-cache-audit.md). It leaves one item to deployment rather than code: `provision-local-erasure` must not run beside `serve` |
| Recorded decider activation | A note on Redmine #1438 |

The other conditions in ADR-097 and ADR-110 are tracked on #1619 and #1438.

## 2. Builds

```bash
cargo build --locked -p piglor-gateway --features test-support
cargo build --locked -p piglor-owner --features test-support
```

Without the feature:

- `piglor-owner` on Linux prints `Error: Unavailable(PlatformUnsupported)` and exits
  nonzero.
- `piglor-gateway install-owner-store` is not a command. It prints the usage text **and
  exits 0**. Check for the success line in section 5, not only the exit status.
- `piglor-gateway serve --owner-store` and `piglor-gateway migrate-mode --owner-store` refuse
  with `--owner-store is not available in this build`.

## 3. Who runs what, and where

- **One user.** The database directory must be an absolute path, owned by the effective user
  of the process that opens it, mode `0700`, and not on NFS. The main file must be a
  singly linked regular file, mode `0600`, owned by the same user, in WAL mode. So the
  Gateway, the installer and `piglor-owner` must all run as the same user.
- **The owner needs a local seat and a terminal.** The PIN prompt uses `/dev/tty`, and the
  key is opened over hidraw. ADR-110 E20 relies on the systemd `uaccess` ACL for the user
  with the active local seat. The units in `deploy/systemd/owner-store` therefore run the
  Gateway as that user; the other units under `deploy/systemd` run it as `pigloros` and are not
  for an owner store.
- **Owner state directory.** `$XDG_STATE_HOME/pigloros`, or `~/.local/state/pigloros` when
  `XDG_STATE_HOME` is unset. It holds the encryptor lock, the owner signing key and the
  owner's other state. Use the same one for every command on a store. Deleting or replacing
  it can make the store's data unreadable.

## 4. Credentials

Each credential directory must hold **exactly** the named file. The directory must be an
absolute path, mode `0700`, and the file mode `0400`, both owned by the effective user.

| Command | Credential name | Content | `$CREDENTIALS_DIRECTORY` must be |
| --- | --- | --- | --- |
| `install-owner-store` | `pigloros.gateway-revocation-signer` | 32 raw bytes (Ed25519 seed) | `/run/credentials/piglor-gateway-owner-store-install.service` |
| `serve --owner-store` | `pigloros.gateway-revocation-signer` | the same 32 bytes | `/run/credentials/piglor-gateway.service` |
| `provision-local-principal` | `pigloros.local-principal` | TOML document, at most 16 KiB | `/run/credentials/piglor-gateway-local-principal-provision.service` |
| `provision-local-principal --owner-store` | `pigloros.local-principal` **and** `pigloros.gateway-revocation-signer` | the document and the same 32 bytes | `/run/credentials/piglor-gateway-owner-store-principal-provision.service` |

`piglor-owner` reads no systemd credential.

No NixOS module under `deploy/nixos` declares Gateway or installer services or their
credentials (it holds the mountfsd module and the evidence guests), so there is no NixOS
credential list to change. This table is the list to use when such a module is written.

The units in [`deploy/systemd/owner-store`](../deploy/systemd/owner-store) run these steps as
services, in the order the Gateway README gives under
[Owner store deployment](../apps/piglor-gateway/README.md#owner-store-deployment). **They do
not work yet**, so the test in this runbook runs every command by hand:

- A deployable build has none of `install-owner-store`, `serve --owner-store` and
  `provision-local-principal --owner-store`.
- A unit that loads a credential is refused: the checks above require a directory of mode
  `0700` owned by the service user, which systemd does not create. Pull request #2262 changes
  which directories are accepted. It is not merged; when it is, the hand-made directories in
  sections 5 and 6 must be checked against it again.

The hand-made directories use the unit paths, so do this on a host where none of these units
is installed or running.

For a unit, encrypt the signer seed as the Gateway README does for other credentials:

```bash
systemd-creds encrypt --name=pigloros.gateway-revocation-signer \
  --with-key=host+tpm2 signer.seed pigloros.gateway-revocation-signer.cred
```

Keep the seed. The installer and every `serve --owner-store` need the same one, and no
command rotates it.

## 5. Set up a store

Run these in one shell, as the user from section 3. The steps use a new test store. The
paths under `/run/credentials` need `sudo` once to create them by hand; a systemd unit
creates them itself.

```bash
export TEST=$HOME/pigloros-activation-test       # an absolute path on a local filesystem
export DB=$TEST/db/gateway.db
export XDG_STATE_HOME=$TEST/state
export GATEWAY=$PWD/target/debug/piglor-gateway
export OWNER=$PWD/target/debug/piglor-owner
umask 077
mkdir -p "$TEST/db" "$XDG_STATE_HOME" "$TEST/signer"
chmod 0700 "$TEST" "$TEST/db" "$XDG_STATE_HOME" "$TEST/signer"
```

The **subject** is a non-nil ULID that you choose. It is also the actor that creates the
subject's Timeline.

```bash
export SUBJECT=01JC0GATEWAYQ0CA1ACT0R0000
```

### 5.1 Bind the store's execution mode

Only a `serve` without `--owner-store` binds an empty store. Start it, wait for it to
listen, then stop it with Ctrl-C.

```bash
"$GATEWAY" serve --profile gateway-mode-local-v1 127.0.0.1:8080 "$DB"
```

### 5.2 Provision the Local Principal

Do this before installation: this command opens the store the ordinary way, which an
installed store refuses.

```bash
UNIT=/run/credentials/piglor-gateway-local-principal-provision.service
sudo install -d -m 0700 -o "$USER" "$UNIT"
cat > "$UNIT/pigloros.local-principal" <<EOF
principal_id = "01JC0GATEWAYQ0CA1PR1NC1PA1"
trust_domain = "local"
actor_entity_ids = ["$SUBJECT"]
operations = ["session.read", "timeline.create", "timeline.events.read"]
EOF
chmod 0400 "$UNIT/pigloros.local-principal"
CREDENTIALS_DIRECTORY=$UNIT "$GATEWAY" provision-local-principal "$DB"
```

An exact retry is accepted. A store holds one Local Principal and cannot rotate it.

A document with a `[consent]` table provisions in two phases: this run is the first, and the
second runs on the installed store after the owner recorded the consents (section 7.1).

### 5.3 Create the subject's one Timeline

The owner commands need the subject to own **exactly one** root Timeline. Start the same
`serve` command as in 5.1, then in a second shell, which needs the subject again:

```bash
export SUBJECT=01JC0GATEWAYQ0CA1ACT0R0000
curl -sS -X POST http://127.0.0.1:8080/v1/timelines \
  -H "x-piglor-actor-entity: $SUBJECT" \
  -H 'content-type: application/json' \
  -d '{"name":"subject-root"}'
```

Run it once. A second root for the same subject makes every owner command refuse with
`subject unavailable`. Stop the Gateway with Ctrl-C.

### 5.4 Install the owner store

Stop every process that uses the store first. The installer takes the sibling mode lock
(`<sqlite-path>.gateway-mode.lock`) exclusively. `serve --owner-store`,
`migrate-mode --owner-store`, `provision-local-principal --owner-store` and `piglor-owner` do
not take that lock, so the installer does not detect them.

```bash
head -c 32 /dev/urandom > "$TEST/signer/pigloros.gateway-revocation-signer"
chmod 0400 "$TEST/signer/pigloros.gateway-revocation-signer"
UNIT=/run/credentials/piglor-gateway-owner-store-install.service
sudo install -d -m 0700 -o "$USER" "$UNIT"
install -m 0400 "$TEST/signer/pigloros.gateway-revocation-signer" "$UNIT/"
CREDENTIALS_DIRECTORY=$UNIT "$GATEWAY" install-owner-store "$DB"
```

Expected output: `Owner store installed`. A rerun prints `Owner store already installed`
and registers nothing. A rerun does not check the seed; a wrong one is refused when the
Gateway loads its signer.

The installer checks the preconditions, registers the Gateway signer (identity
`piglor-gateway`, role `TimelineIntegritySigning`, epoch 1 on a new registry), then creates
the coordination directory. From then on an ordinary open of the store is refused, so
`migrate-mode` without `--owner-store` and the other commands that open a store that way no
longer work on it ([section 6](#6-serve-the-installed-store) gives the owner-store form). If it
fails after the registration, rerun it with the same seed.

## 6. Serve the installed store

```bash
UNIT=/run/credentials/piglor-gateway.service
sudo install -d -m 0700 -o "$USER" "$UNIT"
install -m 0400 "$TEST/signer/pigloros.gateway-revocation-signer" "$UNIT/"
CREDENTIALS_DIRECTORY=$UNIT "$GATEWAY" serve --profile gateway-mode-local-v1 \
  --owner-store 127.0.0.1:8080 "$DB"
```

The path must be absolute. `--owner-store` cannot be combined with
`--require-local-fork-authority`, `--require-local-erasure` or `--owntracks-owner-key`. The
profile Gateway installs no World catalogue or world bodies.

Startup order:

1. Parse the arguments and check that `$CREDENTIALS_DIRECTORY` names the unit path.
2. Check the execution-mode predicates (listeners, network grants, `LEDGER_SOURCE`, and for
   Air-Gapped the network namespace).
3. Load the Prediction Ledger.
4. Check the credential directory's contents, then lock and lease the store.
5. Load the signer of the registry's active epoch and recover the erasure host.
6. Check that the host's fence rows are reconciled, then the store's execution-mode binding,
   then load the Local Principal.
7. Start the profile Gateway and recover any interrupted consent revocation.

The first refusal ends the startup with a nonzero exit.

Stop it with Ctrl-C (`SIGINT`) or `SIGTERM`, which drains the Gateway and closes the store.

After testing, remove the hand-made directories under `/run/credentials`; they hold a copy
of the signer seed. Remove only these four (the last is made in section 7.1), never
`/run/credentials` itself:

```bash
sudo rm -rf /run/credentials/piglor-gateway-local-principal-provision.service \
  /run/credentials/piglor-gateway-owner-store-install.service \
  /run/credentials/piglor-gateway.service \
  /run/credentials/piglor-gateway-owner-store-principal-provision.service
```

To change the execution mode of the installed store, stop `serve` and the owner commands, then
run the owner-store form of `migrate-mode`. Only `--owner-store` selects it:

```bash
"$GATEWAY" migrate-mode --owner-store "$DB" \
  --from gateway-mode-local-v1 --to gateway-mode-air-gapped-v1
```

It takes the lock inside the coordination directory exclusively, so it refuses with
`protected store mode lock unavailable` while the store is in use. It needs no signer
credential. A target without network refuses a store whose Local Principal holds the network
capability.

## 7. Owner commands

```text
piglor-owner <command> <subject-id> <sqlite-path> [<field-tag>]
```

| Command | Input | Output | Key ceremony |
| --- | --- | --- | --- |
| `enroll` | none | none | enrollment |
| `write-field` | plaintext on standard input (not a terminal) | none | unlock |
| `read-field` | none | plaintext on standard output (not a terminal) | unlock |
| `grant-consent` | policy document on standard input (not a terminal) | none | unlock, once per grant |
| `rotate` | subject ID typed on the terminal | none | enrollment of a new epoch |
| `destroy` | subject ID typed on the terminal | none | none |

The only field tag is `persona.preference_weights`. The store path must be the installed
store. There is no `unlock` command: `read-field` and `write-field` unlock. `destroy`
removes every data key of the subject and cannot be undone. The commands may run while the
Gateway serves the same store.

`grant-consent` needs the Principal's consent Timeline, which only a Local Principal
document with a `[consent]` table creates. Its document is:

```toml
[consent]
subject = "<subject-id>"
grantee = "<entity-id>"

[[consent.grants]]
purpose = "operation"
modalities = 0
min_geo_resolution = 0
fork_permitted = false
export_permitted = true
retention_days = 0
expiry_secs = 0
```

It takes 1 to 16 grants, and `subject` must equal the subject ID argument.

### 7.1 Second provisioning phase

After `grant-consent` recorded the document's consents, stop `serve` and run the same document
again, with the signer beside it in the directory of this form's unit:

```bash
UNIT=/run/credentials/piglor-gateway-owner-store-principal-provision.service
sudo install -d -m 0700 -o "$USER" "$UNIT"
install -m 0400 /run/credentials/piglor-gateway-local-principal-provision.service/pigloros.local-principal "$UNIT/"
install -m 0400 "$TEST/signer/pigloros.gateway-revocation-signer" "$UNIT/"
CREDENTIALS_DIRECTORY=$UNIT "$GATEWAY" provision-local-principal --owner-store "$DB"
```

The command takes the store's lock and consent lease, recovers any interrupted consent
revocation, commits the consent-bound grants and closes the store. It opens no route. While a
`serve --owner-store` holds the store it refuses with `gateway consent lease held`. An exact
retry is accepted. The shipped unit for this form is
`deploy/systemd/owner-store/piglor-gateway-owner-store-principal-provision.service`.

## 8. Real security key test

This is the Linux R-tier PRF proof: enroll and unlock with a real key on the Linux target.
It gates activation only, not a pull request or a release. A cross-platform Windows check
is not part of it.

**Before you start**

- A FIDO2 key with a PIN already set (PiglorOS does not set PINs). It must report
  `FIDO_2_1` or `FIDO_2_1_PRE`, PIN/UV auth protocol 2, `pinUvAuthToken`, `hmac-secret`
  and ES256.
- Exactly one FIDO device connected.
- A real terminal in a local seat session on the target.
- Sections 2 to 5 done on a test store. When the proof is finished, remove the hand-made
  credential directories as section 6 shows, even if you did not run `serve`.

**Procedure**

```bash
git rev-parse HEAD                                 # record the commit
"$OWNER" enroll "$SUBJECT" "$DB"                   # 3 PIN or UV entries, 3 touches
echo "enroll exit=$?"

printf '\xa1\x61a\x82\xf9\x38\x00\xf9\x3c\x00' > "$TEST/weights.cbor"
# write-field: 1 PIN or UV entry, 1 touch
"$OWNER" write-field "$SUBJECT" "$DB" persona.preference_weights < "$TEST/weights.cbor"
echo "write exit=$?"

# read-field: 1 PIN or UV entry, 1 touch
"$OWNER" read-field "$SUBJECT" "$DB" persona.preference_weights > "$TEST/weights.out"
echo "read exit=$?"

cmp "$TEST/weights.cbor" "$TEST/weights.out" && echo "round trip: equal"
```

A key with built-in user verification is asked for it first. A rejected verification is
retried while the key reports retries left; when it is blocked or exhausted the command
falls back to the PIN.

The proof passes when all three commands exit 0 and `cmp` reports equal files. A second
`read-field` after unplugging and reinserting the key also checks that the unlock does not
depend on the first session.

**Result template.** Record it as a note on Redmine #1438 and link it from #1619. Do not
paste the PIN, the signer seed or any file from the state directory.

```text
Linux ADR-097 section 5 PRF proof
Date:
Operator:
Repository commit:
Distribution, kernel, systemd version:
Security key vendor, model, firmware:
Built-in user verification or PIN:
enroll:       exit ___   PIN/UV entries ___   touches ___
write-field:  exit ___
read-field:   exit ___
cmp of written and read bytes:        equal / different
read-field after reinserting the key: exit ___ / not run
Error lines seen (verbatim):
Deviations from the runbook:
Result:       PASS / FAIL
```

## 9. Refusals and recovery

`piglor-gateway` prints `Error: <text>` and exits nonzero.

### Installer

| Text | Meaning and recovery |
| --- | --- |
| `Usage: piglor-gateway install-owner-store <sqlite-path>` | Pass exactly one path |
| `systemd credentials require CREDENTIALS_DIRECTORY` / `credential directory does not match its systemd unit` | Use the installer's path in section 4 |
| `credential unavailable` / `credential invalid` | The directory is missing or fails the checks in section 4, or holds anything but the signer |
| `the Gateway signer credential is not a 32-byte seed` | Supply exactly 32 bytes |
| `store execution-mode lock is unavailable` | A `serve` without `--owner-store`, an offline writer or `migrate-mode` without `--owner-store` holds the sibling lock, or the lock file cannot be opened. Stop it and rerun |
| `storage error: protected store installation unavailable` | A file or directory precondition in section 3 failed, the file is not a WAL SQLite database, or a `-journal` file exists. Nothing is replaced; correct it and rerun. An entry left without owner permission bits must be removed by hand |
| `key identity is already registered with different material` (or another key registry text) | The registry, before installation, holds a different signer. Use the original seed |

### `serve --owner-store`

| Text | Meaning and recovery |
| --- | --- |
| `--owner-store requires an SQLite path` and the other parse refusals | Fix the arguments |
| `systemd credentials require CREDENTIALS_DIRECTORY` / `credential directory does not match its systemd unit` | Use the path in section 4 |
| `the owner store path must be an absolute file path` | Give an absolute path |
| `credential unavailable` / `credential invalid` | The credential directory: it must pass section 4 and hold only the signer |
| `the revocation signer credential is unavailable or invalid` | The signer file itself: it must be a regular file, mode `0400`, owned by the effective user, at most 32 bytes |
| `a composed listener is outside the execution mode's ingress`, `a network-bearing feature requires its --network-grant`, `the execution mode accepts no --network-grant`, `LEDGER_SOURCE must be a local filesystem path`, `air-gapped-no-route refused the Air-Gapped mode: ...` | Execution-mode predicates, checked before the store. See the Gateway README |
| `protected store mode lock unavailable` | The lock inside the coordination directory is missing or unsafe (the store is not installed) or cannot be taken. The sibling lock of `migrate-mode` without `--owner-store` and of the installer is a different lock |
| `gateway consent lease held` | Another Gateway serves this store. Run one |
| `gateway consent lease unavailable` / `protected owner store unavailable` | The store is not installed, or a section 3 precondition fails |
| `protected owner store mode binding refused` | The store was never bound. Recreate the test store and run 5.1 first |
| `the owner store has no active Gateway revocation signer` | The registry holds none. Register it with the installer before installation; an installed store has no command for this |
| `the revocation signing seed is not 32 bytes`, `signing key does not match the registered identity` and other key registry texts | Use the registered seed |
| `the erasure host is not ready with reconciled fence rows` | Host recovery did not reconcile the erasure fence rows. Keep the store and report it |
| `store is bound to another execution mode; run migrate-mode, or migrate-mode --owner-store for a store served with --owner-store` | Pass the bound `--profile`, or change the mode as in section 6 |
| `the owner store records no local principal` | Provisioning (5.2) was not done before installation |
| `consent revocation recovery failed: ...` | An interrupted revocation could not be completed. Keep the store and report it |

### Owner commands

`piglor-owner` prints one `error: <text>` line. Usage errors exit 2, all others exit 1.

| Text | Meaning and recovery |
| --- | --- |
| `store unavailable` | Not installed, locked, or not the qualified store |
| `process hardening failed` | The process could not be made non-dumpable with core dumps off |
| `erasure fence unreadable` | The store's erasure fence table cannot be read (at startup, or for the subject's Timeline in `destroy`). Keep the store and report it |
| `owner interface unavailable` | Encryptor lock, state directory, signing key file, unbound store or startup checks failed. Check section 3; only one owner command runs at a time |
| `owner signing identity refused` | `owner-signing-key.v1` in the state directory is missing while the store has a registered identity, or does not match it. Restore the original state directory |
| `registry refused` | `write-field`, `grant-consent` or `read-field` before `enroll`; `write-field` or `grant-consent` after `destroy`; or the key registry or key store cannot be read or refused the operation |
| `state directory unavailable` | Set an absolute `XDG_STATE_HOME` or `HOME` |
| `subject unavailable` | The subject does not own exactly one root Timeline, or the consent Timeline is missing |
| `authenticator unavailable` | No terminal, not exactly one FIDO device, or no access to its hidraw node |
| `ceremony failed` | Wrong or blocked PIN, timeout, missing touch, unplugged key, or an unsupported key. A blocked PIN needs the key to be reset or power-cycled. A wrong PIN is not retried; only a rejected built-in verification is (section 8) |
| `already enrolled` / `not enrolled` | Enroll once. `rotate` and `destroy` need an enrolled subject |
| `destruction pending, retry later` | Run the command again later |
| `destruction failed` / `destruction pending under another authorization` | Keep the store and report it |
| `invalid input document`, `invalid field tag`, `standard input is a terminal`, `standard output is a terminal`, `input too large` | Fix the input or redirection |
| `confirmation mismatch` | Type the subject ID exactly, in upper case |
| `write refused` / `read refused` | The store or key registry refused, for example under an erasure fence or after `destroy` |

## 10. Known gaps

These are not specified or not implemented. Do not work around them on a real store.

1. **Units.** The owner-store units do not work yet ([section 4](#4-credentials)), and no
   NixOS module declares them.
2. **Signer rotation or late registration** on an installed store has no command.
3. **Consent quarantine** after startup is reported only as HTTP `503`; restart the Gateway.
   No operator surface reports the cause.
4. **Uninstall and backup/restore** of an installed store have no documented procedure.
