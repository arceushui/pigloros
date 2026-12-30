# Setup guide

This guide takes a new Linux host to a running PiglorOS Gateway and its web server, in Local or
Air-Gapped mode. When you are done, give the person who will use it the [use guide](user-guide.md)
and their id.

## Read this first

Not everything this guide needs can be downloaded yet:

- **No release package of the Gateway exists.** Someone has to build the `piglor-gateway` program
  from the source code and give it to you with the `deploy/systemd` folder.
- **The web package is not published either.** Someone has to assemble it. It holds `bin/pos`,
  `systemd/`, `client/`, the licence notices, an SBOM and `SHA256SUMS`.
- **The web client in this version is a test page**, not the Workbench that the use guide
  describes. The test page only creates one Scenario Room and reads it back. It takes its two ids
  from the address:
  `http://localhost:8081/#actor=<person id>&governance=<governance_record_id>`. Step 2 writes both:
  the person id is in `/root/setup/person-id.txt`, and `governance_record_id` is a line of
  `/root/setup/local-principal.toml`.
- **The signing tool has to be built from the source code** too. See
  [For the person who signs](#for-the-person-who-signs).

Once you have those files, you need no source code, no database tool and no repair by hand.

Two more limits:

- **Decision Previews and simulated actions are off** in a normal install. See
  [Decision Previews](#decision-previews).
- **In Air-Gapped mode, no way for a person's browser to reach the web client is shipped.** See
  [Air-Gapped mode](#air-gapped-mode).

## What you need

- A host with systemd 255 or newer on Linux 6.4 or newer, a TPM2 (`systemd-creds has-tpm2`; a
  virtual TPM counts) and `curl`. You work as root.
- A second computer that keeps the signing keys. They never go to the host.
- In one directory on the host, for example `/root/import`:
  - the program `piglor-gateway`;
  - the files and folders inside `deploy/systemd`;
  - the web package, in a folder named `web`.

Run every command below in that directory, after `umask 077`.

A host runs one mode, **Local** or **Air-Gapped**. Choose now: the first start writes the mode into
the database. In Air-Gapped mode the Gateway has no network.

## 1. Install

```bash
(cd web && sha256sum --check SHA256SUMS)

useradd --system --user-group --no-create-home --home-dir /var/lib/pigloros \
  --shell /usr/sbin/nologin pigloros
install -o root -g root -m 0755 piglor-gateway /usr/bin/piglor-gateway
install -d -o root -g root -m 0700 /etc/credstore.encrypted
install -o root -g root -m 0644 piglor-gateway-*.service /etc/systemd/system/
install -o root -g root -m 0644 journald@pigloros.conf /etc/systemd/

install -o root -g root -m 0755 web/bin/pos /usr/bin/pos
install -d -o root -g root -m 0755 /usr/share/pigloros-web /usr/share/pigloros-web/client
cp -r web/client/. /usr/share/pigloros-web/client/
chmod -R u=rwX,go=rX /usr/share/pigloros-web/client
install -o root -g root -m 0644 web/systemd/piglor-web.service /etc/systemd/system/
```

Then install the serve unit of your mode. For Local:

```bash
install -o root -g root -m 0644 piglor-gateway.service /etc/systemd/system/
```

For Air-Gapped, which also puts the web server into the Gateway's private network:

```bash
install -o root -g root -m 0644 air-gapped/piglor-gateway.service /etc/systemd/system/
install -d -o root -g root -m 0755 /etc/systemd/system/piglor-web.service.d
install -o root -g root -m 0644 web/systemd/piglor-web.service.d/air-gapped.conf \
  /etc/systemd/system/piglor-web.service.d/air-gapped.conf
```

## 2. Make the setup documents

This writes three files with new ids, readable by root only:

```bash
mkdir /root/setup
pos web setup-files /usr/share/pigloros-web/client --out /root/setup
```

- `local-principal.toml`: what the one person of this host may do, with their id and the
  `governance_record_id`;
- `world-bodies.toml`: the body a simulated action acts on;
- `person-id.txt`: the id the person signs in with.

A host holds one person, and the Local Principal cannot be changed later. Keep copies of the
documents off the host. If the client is replaced by one that needs more, you need a new database.

## 3. First start

The first start creates the database and binds it to your mode. Check that the Gateway answers,
then stop it.

Local:

```bash
systemctl daemon-reload
systemctl start piglor-gateway.service
curl --fail --retry 30 --retry-delay 1 --retry-connrefused http://127.0.0.1:8080/health
systemctl stop piglor-gateway.service
```

Air-Gapped, where only the Gateway's own network reaches it:

```bash
systemctl daemon-reload
systemctl start piglor-gateway.service
nsenter --target "$(systemctl show --property=MainPID --value piglor-gateway.service)" --net \
  curl --fail --retry 30 --retry-delay 1 --retry-connrefused http://127.0.0.1:8080/health
systemctl stop piglor-gateway.service
```

`systemctl start` can succeed although the Gateway then refuses to start, so always check health.
The reason for a refusal is in `journalctl --namespace=pigloros -u piglor-gateway.service`.

## 4. Provision

The `--tpm2-pcrs=` in the commands below binds each credential to this host's TPM but not to the
state of Secure Boot, so a Secure Boot update does not lock it.

The Gateway stays stopped. Each `systemctl start` here waits for its command and fails if the
command fails. `journalctl -u <unit name>` says why.

**Local Principal.** This first run says that the consents are still to be recorded. That is
expected; step 7 records them.

```bash
systemd-creds encrypt --name=pigloros.local-principal --with-key=host+tpm2 --tpm2-pcrs= \
  /root/setup/local-principal.toml /etc/credstore.encrypted/pigloros.local-principal.cred
systemctl start piglor-gateway-local-principal-provision.service
```

**World bodies.**

```bash
systemd-creds encrypt --name=pigloros.world-bodies --with-key=host+tpm2 --tpm2-pcrs= \
  /root/setup/world-bodies.toml /etc/credstore.encrypted/pigloros.world-bodies.cred
systemctl start piglor-gateway-world-bodies-provision.service
```

**Trust state.** Get two files from the signer: the first trust record (here `local-e1.tps1`) and
`release-trust.toml`.

```bash
systemd-creds encrypt --name=pigloros.release-trust --with-key=host+tpm2 --tpm2-pcrs= \
  release-trust.toml /etc/credstore.encrypted/pigloros.release-trust.cred
install -d -o pigloros -g pigloros -m 0700 /var/lib/pigloros
install -o root -g pigloros -m 0640 local-e1.tps1 /var/lib/pigloros/trust-policy-genesis.tps1
systemctl start piglor-gateway-trust-state-provision.service
```

**Erasure bundle.** Without it the person cannot erase their data. Make the key on the host; the
encrypted file is its only copy.

```bash
head -c 32 /dev/urandom | systemd-creds encrypt --name=pigloros.local-erasure-signer \
  --with-key=host+tpm2 --tpm2-pcrs= - /etc/credstore.encrypted/pigloros.local-erasure-signer.cred
```

On an Air-Gapped host only, name its own signing root:

```bash
mkdir -p /etc/systemd/system/piglor-gateway-local-erasure-provision.service.d
printf '[Service]\nEnvironment=PIGLOR_ERASURE_ROOT=erasure-bundle/airgap\n' \
  > /etc/systemd/system/piglor-gateway-local-erasure-provision.service.d/erasure-root.conf
systemctl daemon-reload
```

Write the bundle and note the `signer_key_id` line:

```bash
systemctl start piglor-gateway-local-erasure-provision.service
journalctl -u piglor-gateway-local-erasure-provision.service
```

Give the signer `/var/lib/pigloros/local-erasure-bundle.elb1` and the `signer_key_id`. When the
`local-erasure-bundle.elb1s` comes back:

```bash
systemd-creds encrypt --name=pigloros.local-erasure-bundle --with-key=host+tpm2 --tpm2-pcrs= \
  /var/lib/pigloros/local-erasure-bundle.elb1 \
  /etc/credstore.encrypted/pigloros.local-erasure-bundle.cred
systemd-creds encrypt --name=pigloros.local-erasure-bundle-signature --with-key=host+tpm2 --tpm2-pcrs= \
  local-erasure-bundle.elb1s \
  /etc/credstore.encrypted/pigloros.local-erasure-bundle-signature.cred
mv /var/lib/pigloros/local-erasure-bundle.elb1 /root/
```

**Export signing key.** Keep the public key line that the journal shows.

```bash
head -c 32 /dev/urandom | systemd-creds encrypt --name=pigloros.gateway-export-signer \
  --with-key=host+tpm2 --tpm2-pcrs= - /etc/credstore.encrypted/pigloros.gateway-export-signer.cred
systemctl start piglor-gateway-export-signer-provision.service
journalctl -u piglor-gateway-export-signer-provision.service
```

The Gateway does not sign exports yet: every export says `unsigned`. The encrypted credential is
the only copy of this key. If it is lost, the Gateway no longer starts with the drop-in of step 5.
Run the first two commands above again (they make a new key and register it),
then start the Gateway. The journal shows a new public key line, which replaces the old one.

## 5. Serve with erasure

Local:

```bash
mkdir -p /etc/systemd/system/piglor-gateway.service.d
install -o root -g root -m 0644 drop-ins/local-erasure.conf \
  /etc/systemd/system/piglor-gateway.service.d/local-erasure.conf
```

Air-Gapped:

```bash
mkdir -p /etc/systemd/system/piglor-gateway.service.d
install -o root -g root -m 0644 drop-ins/air-gapped-local-erasure.conf \
  /etc/systemd/system/piglor-gateway.service.d/local-erasure.conf
```

Then:

```bash
systemctl daemon-reload
systemctl enable --now piglor-gateway.service
```

Check health as in step 3.

## 6. Switch on resident keys

These keys protect what the person writes and the purposes of their consents. Without them the
Gateway refuses to save a Preference or an OptionSpec, and no consent is recorded. Once they are on, the Gateway no longer starts without the erasure setup.

```bash
systemctl stop piglor-gateway.service
install -m 0755 piglor-gateway-resident-keys.sh /usr/local/sbin/piglor-gateway-resident-keys
piglor-gateway-resident-keys switch-on /var/lib/pigloros/gateway.db
```

**This guide does not set up a backup of the key file.** Until you set one up, losing the key file
loses what it protects. **Never** copy the key file, `/etc/credstore.encrypted` or
`/var/lib/systemd/credential.secret` into an ordinary backup or snapshot. The
[resident keys operator guide](../resident-keys-operator-guide.md) says how to back the keys up, and the
[operator runbook](../gateway-operator-runbook.md) covers backup, restore and
upgrade of the database.
Once you do, **a database backup may be at most 365 days old**.

## 7. Record the consents

The Gateway is still stopped:

```bash
head -c 32 /dev/urandom | systemd-creds encrypt --name=pigloros.gateway-revocation-signer \
  --with-key=host+tpm2 --tpm2-pcrs= - /etc/credstore.encrypted/pigloros.gateway-revocation-signer.cred
systemctl start piglor-gateway-local-principal-provision.service
systemctl start piglor-gateway.service
```

Check health again.

The encrypted credential is the only copy of this signing key. The running Gateway does not read
it. It is needed only by a run of the Local Principal unit that still has consents to record, and
the database never replaces a key it has registered: if the key is lost after a run registered it
and before every consent is recorded, you need a new database.

## 8. Start the web server

```bash
pos web check /usr/share/pigloros-web/client --setup /root/setup/local-principal.toml
systemctl enable --now piglor-web.service
journalctl -u piglor-web.service
```

`pos web check` fails if the client needs a permission or consent that the document does not
grant. The unit's log shows a digest of the client's file list. Compare it with the digest that
whoever gave you the package states.

On a Local host, check that the web server reaches the Gateway:

```bash
curl --fail http://localhost:8081/health
```

The person opens `http://localhost:8081/` **in a browser on the host itself**. The web server
listens on the loopback addresses only. Give them the id in `/root/setup/person-id.txt`.

## Air-Gapped mode

The Gateway and the web server share a private network with no way out. `127.0.0.1` there is not
the host's `127.0.0.1`, so an ordinary browser on the host cannot open the client. Check the web
server like this:

```bash
nsenter --target "$(systemctl show --property=MainPID --value piglor-gateway.service)" --net \
  curl --fail http://localhost:8081/health
```

No supported way to run a person's browser inside that network is shipped yet.

To carry files to the host, use a small disk that never holds a private key or a seed: only the
program, `deploy/systemd`, the web package, the trust record, `release-trust.toml` and the signed
bundle file. Note each file's `sha256sum` before, attach the disk read-only with
`mount -o ro,nosuid,nodev,noexec`, and compare the values after copying.

To take `local-erasure-bundle.elb1` off the host for signing, attach such a disk and mount it
without `ro` (`-o nosuid,nodev,noexec`). Copy the file, compare the `sha256sum` of both copies,
unmount and detach the disk.

`local-principal.toml`, `world-bodies.toml` and `person-id.txt` are made on the host and are
private (only their owner may read them; `local-principal.toml` holds the id the person signs in
with). Do not put them on the transfer disk.

## Decision Previews

A normal install refuses to make a Decision Preview, so the person cannot send a simulated action
either. The client then says "This Gateway is not set up to do this."

They work only on a **Local** host, and only with a `piglor-gateway` that was built with a release
profile table. None is published. Ask whoever built your program. If it has a table, your trust
record and `release-trust.toml` must be the ones the table names. They should also tell you
whether to turn previews on. To do so:

```bash
cat > /etc/systemd/system/piglor-gateway.service.d/zz-previews.conf <<'END'
[Service]
ExecStart=
ExecStart=/usr/bin/piglor-gateway serve --profile gateway-mode-local-v1 127.0.0.1:8080 /var/lib/pigloros/gateway.db --require-local-erasure --require-export-signer --allow-positive-registration
END
systemctl daemon-reload
systemctl restart piglor-gateway.service
journalctl --namespace=pigloros -u piglor-gateway.service
```

The journal says whether registration is active, and if not, why. Delete the file and restart to
turn it off. An Air-Gapped Gateway cannot make previews yet.

For the simulated action the person is asked for two numbers: the catalogue version is `1`, and
the World Tick is any whole number, such as `1`.

**The Projection stays empty after a simulated action.** This is expected at first launch: the
action is recorded in the Timeline, and nothing yet computes an outcome from it.

## For the person who signs

Work on your own computer, never on the host. Build the tool from the source code:

```bash
cargo build --release -p pos-conformance --no-default-features --bin sign-conformance-report --locked
```

Make an operator key and a bundle key once. Each command asks for a passphrase, which cannot be
recovered.

```bash
sign-conformance-report generate-key --out local-operator.pem
sign-conformance-report generate-key --out local-bundle.pem
sign-conformance-report public-key --key local-bundle.pem
```

Make the first trust record. Choose a date in the future:

```bash
sign-conformance-report trust-snapshot --operator-key local-operator.pem \
  --bundle-root erasure-bundle/local=<public key of local-bundle.pem> \
  --policy-id pigloros-local --epoch 1 --valid-through 2028-01-01T00:00:00Z \
  --out local-e1.tps1
```

Write `release-trust.toml`. The operator public key is the one of `local-operator.pem`, and the
genesis digest is the `written` line of the last command:

```toml
policy_id = "pigloros-local"
operator_public_key = "<64 lowercase hex characters>"
genesis_digest = "<64 lowercase hex characters>"
deployment_scope = "local"
```

For an Air-Gapped host use its own keys, the root `erasure-bundle/airgap`, its own policy id,
`deployment_scope = "air-gapped"` and the extra line `drift_margin_seconds = 86400`.

Sign the host's erasure bundle. Check that the `signer_key_id` shown is the one the operator of
the host noted:

```bash
sign-conformance-report sign-erasure-bundle --bundle local-erasure-bundle.elb1 \
  --key local-bundle.pem --out local-erasure-bundle.elb1s
```
