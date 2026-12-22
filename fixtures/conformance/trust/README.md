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

These fixtures use the Draft snapshot. A production trust record is built offline instead:
`sign-conformance-report generate-key --out operator.seed` writes a new private seed file and
prints its public key, `public-key --key F` prints it again, and `trust-snapshot` signs a TPS1
whose only trust root is the operator key:

```text
sign-conformance-report trust-snapshot --operator-key operator.seed \
  --policy-id pigloros-conformance --epoch 1 --valid-through 2028-01-01T00:00:00Z \
  --out production-e1.tps1
```

A later record adds `--previous` with the record before it and an `--epoch` greater than that
record's. A first record takes the minimum versions of the Draft list. A later one keeps every minimum
version and revocation of the previous record, raises a version to the Draft list's where that is
higher, adds the kinds only the Draft list has, never lowers or drops one, and adds any `--revoked-key-id` (`ckr1-` and the 64 lowercase hex digits of
the key id) or `--revoked-artifact`. The previous record must have one trust root, which signs it, and
that root is the operator key; after
an operator key change, name the old public key with `--previous-operator-key`. That flag is the
operator's own statement; only the CTP1 chain authenticates the change. The snapshot bound by the
policy epoch that hands the key over still has the old key as its root, so the flag is first used
for the snapshot bound by the epoch after it. Never commit a
production seed.
