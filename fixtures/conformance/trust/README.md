# Conformance trust fixtures (test only)

These files are repository test fixtures. They carry no authority, and a report signed or
admitted with them is never Stable and never organizationally independent: every such
report is Local-relaxation engineering evidence, Candidate-only.

- `report-signing.seed`, `evaluator-release.seed`, `history-signing.seed`,
  `trap-reproduction.seed`, `ni-evidence.seed`, `operator.seed`: public, deterministic Ed25519
  seeds (64 lowercase hex digits). They are not secrets. In order, they sign report attestations,
  evaluator releases, publication-history checkpoints, trap-reproduction attestations,
  non-interference evidence and the trust policy. No production verifier admits them: production
  trust lives in `deploy/conformance/trust/`.
- `conformance-test-only.tps1`: the Draft trust policy snapshot the materialized bundles
  carry.
- `conformance-test-only.ctp1`: the CTP1 trust policy (epoch 1, no predecessor, nothing
  revoked, no operator handover) that admits the five role keys, bound to that snapshot and
  signed with the operator seed. The policy and the snapshot are valid through
  2030-01-01T00:00:00Z, so a publication or verification pins a time before that.

The `conformance_trust_fixtures` test of `pos-conformance` rebuilds both records from the
seeds and fails when a checked-in byte differs. To regenerate, run from this directory (the
root keys are the public keys of the five role seeds, so the operator seed is the only private
key the command reads):

```text
sign-conformance-report draft-snapshot --out conformance-test-only.tps1
sign-conformance-report trust-policy --snapshot conformance-test-only.tps1 \
  --operator-key operator.seed \
  --report-key d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737 \
  --evaluator-key a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0 \
  --history-key d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48 \
  --trap-key c6822637c7d310ec57627be00ba259d253749f4aaf644470cffbe53a35f73242 \
  --ni-evidence-key 34b4d9043156cb6dcf0beb0a2949b7559c940d2bcb6dbe8c53a9b30278e3a746 \
  --policy-id conformance-test-only --minimum-protocol-version 1.0.0 \
  --valid-through 2030-01-01T00:00:00Z --out conformance-test-only.ctp1
```

The command refuses to overwrite an existing output file. Sign a report with
`sign-conformance-report report ... --key report-signing.seed` and an evaluator release with
`sign-conformance-report evaluator-release ... --key evaluator-release.seed`.

A later trust policy is built with `trust-policy --previous` naming the CTP1 record before it,
together with `--previous-snapshot` naming the TPS1 record that one binds. Its `--snapshot` is that
record or a successor of it, and its minimum protocol version is not lower.

## Production keys and records

The fixtures above use the Draft snapshot. A production trust record is built offline instead, on
the owner's own PC. Never commit a production key.

The tool also builds and runs on Windows, without the Draft fixtures and therefore without
`draft-snapshot`:

```text
cargo build --release -p pos-conformance --no-default-features --bin sign-conformance-report --locked
```

The binary is `target/release/sign-conformance-report`, with `.exe` on Windows. The commands below
continue lines with `\`; in PowerShell, write each on one line.

### Keys

`generate-key` writes a new Ed25519 key file, a passphrase-encrypted PKCS#8 PEM (`ENCRYPTED PRIVATE
KEY`, scrypt and AES-256-CBC, readable by OpenSSL 3), and prints its public key. It asks for the
passphrase twice at the terminal without echo; no flag, environment variable or pipe supplies one.
It never replaces a file. There is no way to recover a lost passphrase. A first deployment has four
keys: an operator key for each of the Local and the Air-Gapped VM, and one erasure bundle key for
each VM, separate from the operator keys.

```text
sign-conformance-report generate-key --out local-operator.pem
sign-conformance-report generate-key --out air-gapped-operator.pem
sign-conformance-report generate-key --out local-bundle.pem
sign-conformance-report generate-key --out air-gapped-bundle.pem
sign-conformance-report public-key --key local-bundle.pem
```

On Unix a key file is readable and writable by its owner alone. On Windows it gets the access
rights of its folder, so keep it in a folder only you can read. The line `public-key <hex>` above
the PEM is what refuses a damaged file, so the tool reads no key file without it: OpenSSL can read
these files, but the tool does not read one that OpenSSL wrote. It also refuses a file larger than
4096 bytes, and one that asks for another key derivation than scrypt with N from 2^14 to 2^17, r 8
and p from 1 to 16.

A key file may instead hold one Ed25519 seed as 64 lowercase hex digits, as the fixtures above do.
`sign-erasure-bundle` does not take one.

### Trust snapshots

`trust-snapshot` signs a TPS1 whose trust roots are the operator key (`deployment-operator`) and
one `erasure-bundle/` root for each `--bundle-root`, given as `erasure-bundle/NAME=` and the public
key that `public-key` prints. A record with a bundle root is for a deployment host. A CTP1 binds only
a record with a single trust root, so `trust-policy --snapshot` refuses it. The first record of the
Local VM:

```text
sign-conformance-report trust-snapshot --operator-key local-operator.pem \
  --bundle-root erasure-bundle/local=<public key of local-bundle.pem> \
  --policy-id pigloros-local --epoch 1 --valid-through 2028-01-01T00:00:00Z \
  --out local-e1.tps1
```

The `written <hex>` line it prints is the `genesis_digest` of the Gateway's
[release anchor](../../../apps/piglor-gateway/README.md#local-erasure-authority), and the public key
of the operator key is its `operator_public_key`. The Air-Gapped VM takes the same command with its
own keys, root name, policy id and output.

A later record adds `--previous` with the record before it and an `--epoch` greater than that
record's. It keeps every bundle root of that record; `--bundle-root` adds another one and cannot
give an existing name another key. A bundle root cannot be removed, only
[revoked](#revoking-a-bundle-key).

```text
sign-conformance-report trust-snapshot --operator-key local-operator.pem \
  --previous local-e1.tps1 --policy-id pigloros-local --epoch 2 \
  --valid-through 2029-01-01T00:00:00Z --out local-e2.tps1
```

A first record takes the minimum versions of the Draft list. A later one keeps every minimum
version and revocation of the previous record, raises a version to the Draft list's where that is
higher, adds the kinds only the Draft list has, never lowers or drops one, and adds any
`--revoked-key-id` (`ckr1-` and the 64 lowercase hex digits of the key id,
`erasure-signer/` and those of an ELB1 signer's public key, or `erasure-bundle/NAME`) or `--revoked-artifact`.

The operator root of a record is its trust root outside `erasure-bundle/`. The record that
`trust-snapshot --previous` names must have exactly one, which signs it, and that root is the operator key; after an operator key change,
name the old public key with `--previous-operator-key`. That flag is the operator's own statement;
only the CTP1 chain authenticates the change. The snapshot bound by the policy epoch that hands the
key over still has the old key as its root, so the flag is first used for the snapshot bound by the
epoch after it.

### Revoking a bundle key

`--revoked-key-id erasure-bundle/NAME` revokes that bundle root in the new record, and every later
record keeps the revocation. `NAME` must be a bundle root of the `--previous` record; any other
name is refused. The revocation takes effect only after you
[install the record](../../../apps/piglor-gateway/README.md#trust-policy-operations) and restart the
Gateway; the Local erasure loader then refuses every bundle the root signed. The root stays in the record, so its key cannot come back under another
name, and `--bundle-root` cannot name the revoked key id. To replace the key, make a new one and add
its root under a new name, in the same record:

```text
sign-conformance-report generate-key --out local-bundle-2.pem
sign-conformance-report trust-snapshot --operator-key local-operator.pem \
  --previous local-e2.tps1 --revoked-key-id erasure-bundle/local \
  --bundle-root erasure-bundle/local-2=<public key of local-bundle-2.pem> \
  --policy-id pigloros-local --epoch 3 --valid-through 2029-01-01T00:00:00Z \
  --out local-e3.tps1
```

Then run `provision-local-erasure` with `--issued-by erasure-bundle/local-2` and sign the new ELB1
with the new key, following the
[Gateway's procedure](../../../apps/piglor-gateway/README.md#local-erasure-authority). When the
signer key is compromised, that procedure needs `--revoked-key-id erasure-signer/<64 hex>` in the
same way.

### Erasure bundles

`sign-erasure-bundle` signs the ELB1 that
[`provision-local-erasure`](../../../apps/piglor-gateway/README.md#local-erasure-authority) wrote
into its ELB1S, with the bundle key of that VM. It takes an encrypted key file only. Before it asks
for the passphrase it shows the `issued_by`, `signer_key_id`, store identity and expiry of the ELB1:
check them before you type it. It prints `signed <issued_by> <public key>`. It does not read the
TPS1: check that the two are the root the installed record holds.

```text
sign-conformance-report sign-erasure-bundle --bundle local-erasure-bundle.elb1 \
  --key local-bundle.pem --out local-erasure-bundle.elb1s
```

The output files are placed with a hard link, so on Windows write them to an NTFS drive, not to a
FAT32 or exFAT one.
