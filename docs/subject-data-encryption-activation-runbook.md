# SubjectDataEncryption activation runbook (Linux)

This runbook covers the operator steps for the two-process owner store profile and the
records that activation needs. It describes the checked-in source. It does not activate
anything.

**Status: not activated.** Every command in sections 3 to 7 exists only on Linux in a build
with the `test-support` Cargo feature, until the activation change (Redmine #1619) removes
that gate. `test-support` builds are not deployable
(`scripts/check_test_support_features.py`). Use them only with a throwaway test store.

`piglor-gateway serve --owner-store` is added by pull request #2203. Sections that use it
apply once that change is merged.

## 1. Activation conditions

| Condition | Where it stands |
| --- | --- |
| Real security key test (Linux PRF proof, ADR-097 section 5; ADR-110 amendment E20) | Not recorded. Run [section 8](#8-real-security-key-test) |
| Store cache audit (every in-memory cache of the SQLite adapter is safe with a second writer, or is invalidated per transaction) | Being written as a separate file under `docs/` for Redmine #1619. It is not in the repository yet |
| Recorded decider activation | A note on Redmine #1438 |

The other conditions in ADR-097 and ADR-110 are tracked on #1619 and #1438.

## 2. Builds

```bash
cargo build --locked -p piglor-gateway --features test-support
cargo build --locked -p piglor-owner --features test-support
```

Without the feature:

- `piglor-owner` refuses with `PlatformUnsupported` on Linux.
- `piglor-gateway install-owner-store` is not a command. It prints the usage text **and
  exits 0**. Check for the success line in section 5, not only the exit status.
- `piglor-gateway serve --owner-store` refuses with
  `--owner-store is not available in this build`.

## 3. Who runs what, and where

- **One user.** The database directory must be an absolute path, owned by the effective user
  of the process that opens it, mode `0700`, and not on NFS. The main file must be a
  singly linked regular file, mode `0600`, owned by the same user, in WAL mode. So the
  Gateway, the installer and `piglor-owner` must all run as the same user.
- **The owner needs a local seat and a terminal.** The PIN prompt uses `/dev/tty`, and the
  key is opened over hidraw. ADR-110 E20 relies on the systemd `uaccess` ACL for the user
  with the active local seat. See the service-user gap in [section 10](#10-known-gaps).
- **Owner state directory.** `$XDG_STATE_HOME/pigloros`, or `~/.local/state/pigloros` when
  `XDG_STATE_HOME` is unset. It holds the encryptor lock, the owner signing key and the
  owner's other state. Use the same one for every command on a store. Deleting or replacing
  it can make the store's data unreadable.

## 4. Credentials

Each credential directory must hold **exactly** the named file. The directory must be an
absolute path, mode `0700`, and the file mode `0400`, both owned by the effective user.

| Command | Credential name | Content | `$CREDENTIALS_DIRECTORY` must be |
| --- | --- | --- | --- |
| `install-owner-store` | `pigloros.gateway-revocation-signer` | 32 raw bytes (Ed25519 seed) | any directory that passes the checks above |
| `serve --owner-store` | `pigloros.gateway-revocation-signer` | the same 32 bytes | `/run/credentials/piglor-gateway.service` |
| `provision-local-principal` | `pigloros.local-principal` | TOML document, at most 16 KiB | `/run/credentials/piglor-gateway-local-principal-provision.service` |

`piglor-owner` reads no systemd credential.

No NixOS module under `deploy/nixos` declares Gateway or installer services or their
credentials (it holds the mountfsd module and the evidence guests), so there is no NixOS
credential list to change. This table is the list to use when such a module is written.

Under `deploy/systemd`:

- `piglor-gateway-local-principal-provision.service` already loads
  `pigloros.local-principal`.
- No unit runs `install-owner-store` or `serve --owner-store`.
- `piglor-gateway.service` cannot be used for `serve --owner-store` as it is. It passes
  `--require-local-fork-authority`, which is refused with `--owner-store`, and it loads three
  Fork credentials, while the owner-store serve accepts only the signer credential.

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

A document with a `[consent]` table provisions in two phases. The second phase has no
command for an installed store yet (section 10), so leave the table out for this procedure.

### 5.3 Create the subject's one Timeline

The owner commands need the subject to own **exactly one** root Timeline. Start the same
`serve` command as in 5.1, then in a second shell:

```bash
curl -sS -X POST http://127.0.0.1:8080/v1/timelines \
  -H "x-piglor-actor-entity: $SUBJECT" \
  -H 'content-type: application/json' \
  -d '{"name":"subject-root"}'
```

Run it once. A second root for the same subject makes every owner command refuse with
`subject unavailable`. Stop the Gateway with Ctrl-C.

### 5.4 Install the owner store

Stop every process that uses the store first. The installer takes the store's mode lock
exclusively.

```bash
head -c 32 /dev/urandom > "$TEST/signer/pigloros.gateway-revocation-signer"
chmod 0400 "$TEST/signer/pigloros.gateway-revocation-signer"
CREDENTIALS_DIRECTORY=$TEST/signer "$GATEWAY" install-owner-store "$DB"
```

Expected output: `Owner store installed`. A rerun prints `Owner store already installed`
and registers nothing. A rerun does not check the seed; a wrong one is refused when the
Gateway loads its signer.

The installer checks the preconditions, registers the Gateway signer (identity
`piglor-gateway`, role `TimelineIntegritySigning`, epoch 1 on a new registry), then creates
the coordination directory. From then on an ordinary open of the store is refused. If it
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

Startup order: check the credential directory, lock and lease the store, load the signer of
the registry's active epoch, recover the erasure host, check the execution mode, load the
Local Principal, then recover any interrupted consent revocation. The first refusal ends
the startup with a nonzero exit.

Stop it with Ctrl-C (`SIGINT`), which drains the Gateway and closes the store.

After testing, remove the hand-made directories under `/run/credentials`; they hold a copy
of the signer seed.

## 7. Owner commands

```text
piglor-owner <command> <subject-id> <sqlite-path> [<field-tag>]
```

| Command | Input | Output | Key ceremony |
| --- | --- | --- | --- |
| `enroll` | none | none | enrollment |
| `write-field` | plaintext on standard input (not a terminal) | none | unlock |
| `read-field` | none | plaintext on standard output (not a terminal) | unlock |
| `grant-consent` | policy document on standard input | none | unlock, once per grant |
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
- Sections 2, 3 and 5 done on a test store.

**Procedure**

```bash
git rev-parse HEAD                                 # record the commit
"$OWNER" enroll "$SUBJECT" "$DB"                   # 3 PIN or UV entries, 3 touches
echo "enroll exit=$?"

printf '\xa1\x61a\x82\xf9\x38\x00\xf9\x3c\x00' > "$TEST/weights.cbor"
"$OWNER" write-field "$SUBJECT" "$DB" persona.preference_weights < "$TEST/weights.cbor"
echo "write exit=$?"                               # 1 entry, 1 touch

"$OWNER" read-field "$SUBJECT" "$DB" persona.preference_weights > "$TEST/weights.out"
echo "read exit=$?"                                # 1 entry, 1 touch

cmp "$TEST/weights.cbor" "$TEST/weights.out" && echo "round trip: equal"
```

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
| `credential unavailable` / `credential invalid` | `CREDENTIALS_DIRECTORY` is unset, missing or fails the checks in section 4 |
| `the Gateway signer credential is not a 32-byte seed` | Supply exactly 32 bytes |
| `store execution-mode lock is unavailable` | Another process holds the store. Stop it and rerun |
| `storage error: protected store installation unavailable` | A file or directory precondition in section 3 failed, the file is not a WAL SQLite database, or a `-journal` file exists. Nothing is replaced; correct it and rerun. An entry left without owner permission bits must be removed by hand |
| `key identity is already registered with different material` (or another key registry text) | The registry, before installation, holds a different signer. Use the original seed |

### `serve --owner-store`

| Text | Meaning and recovery |
| --- | --- |
| `--owner-store requires an SQLite path` and the other parse refusals | Fix the arguments |
| `systemd credentials require CREDENTIALS_DIRECTORY` / `credential directory does not match its systemd unit` | Use the path in section 4 |
| `the owner store path must be an absolute file path` | Give an absolute path |
| `credential unavailable` / `credential invalid` | Check the directory holds only the signer, with the modes in section 4 |
| `protected store mode lock unavailable` | `migrate-mode` or the installer holds the store, or the store is not installed |
| `gateway consent lease held` | Another Gateway serves this store. Run one |
| `gateway consent lease unavailable` / `protected owner store unavailable` | The store is not installed, or a section 3 precondition fails |
| `protected owner store mode binding refused` | The store was never bound. Recreate the test store and run 5.1 first |
| `the owner store has no active Gateway revocation signer` | The registry holds none. Register it with the installer before installation; an installed store has no command for this |
| `the revocation signing seed is not 32 bytes`, `signing key does not match the registered identity` and other key registry texts | Use the registered seed |
| `store is bound to another execution mode; run migrate-mode` | Pass the bound `--profile`, or stop everything and run `migrate-mode` |
| `the owner store records no local principal` | Provisioning (5.2) was not done before installation |
| `consent revocation recovery failed: ...` | An interrupted revocation could not be completed. Keep the store and report it |

### Owner commands

`piglor-owner` prints one `error: <text>` line. Usage errors exit 2, all others exit 1.

| Text | Meaning and recovery |
| --- | --- |
| `store unavailable` | Not installed, locked, or not the qualified store |
| `owner interface unavailable` | Encryptor lock, state directory or startup checks failed. Check section 3; only one owner command runs at a time |
| `state directory unavailable` | Set an absolute `XDG_STATE_HOME` or `HOME` |
| `subject unavailable` | The subject does not own exactly one root Timeline, or the consent Timeline is missing |
| `authenticator unavailable` | No terminal, not exactly one FIDO device, or no access to its hidraw node |
| `ceremony failed` | Wrong or blocked PIN, timeout, missing touch, unplugged key, or an unsupported key. A blocked PIN needs the key to be reset or power-cycled; nothing retries automatically |
| `already enrolled` / `not enrolled` | Enroll once; rotate only an enrolled subject |
| `destruction pending, retry later` | Run the command again later |
| `destruction failed` / `destruction pending under another authorization` | Keep the store and report it |
| `invalid input document`, `invalid field tag`, `standard input is a terminal`, `standard output is a terminal`, `input too large` | Fix the input or redirection |
| `confirmation mismatch` | Type the subject ID exactly, in upper case |
| `write refused` / `read refused` | The store or key registry refused, for example under an erasure fence or after `destroy` |

## 10. Known gaps

These are not specified or not implemented. Do not work around them on a real store.

1. **Service user against local seat.** The units run the Gateway as `pigloros`, with a
   `0700` state directory, while the owner needs the same effective user and a local seat
   for the key. No accepted text says how a deployment satisfies both.
2. **No deployment units or NixOS module** for the installer or the owner-store serve.
3. **Consent provisioning phase 2** under the profile exists as a library function
   (`provision_local_principal_under_profile`) but no command calls it.
4. **Signer rotation or late registration** on an installed store has no command.
5. **`SIGTERM`.** `serve` handles only `SIGINT`, and no unit sets `KillSignal`, so
   `systemctl stop` ends the process without the managed store close.
6. **Credential directories created by systemd** have not been shown by any test to pass the
   mode and owner checks in section 4.
7. **Consent quarantine** after startup is reported only as HTTP `503`; restart the Gateway.
   No operator surface reports the cause.
8. **Uninstall and backup/restore** of an installed store have no documented procedure.
