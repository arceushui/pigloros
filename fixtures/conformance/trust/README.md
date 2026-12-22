# Conformance trust fixtures (test only)

These files are repository test fixtures. They carry no authority, and a report signed or
admitted with them is never Stable and never organizationally independent: every such
report is Local-relaxation engineering evidence, Candidate-only.

- `report-signing.seed`, `evaluator-release.seed`, `history-signing.seed`, `operator.seed`:
  public, deterministic Ed25519 seeds (64 lowercase hex digits). They are not secrets. The first
  signs report attestations, the second signs evaluator releases, the third signs
  publication-history checkpoints, the fourth signs the trust policy.
- `conformance-test-only.tps1`: the Draft trust policy snapshot the materialized bundles
  carry.
- `conformance-test-only.ctp1`: the CTP1 trust policy (epoch 1, no predecessor) that admits
  the report-signing, evaluator-release and history-signing keys, bound to that snapshot and
  signed with the operator seed. The policy and the snapshot are valid through
  2030-01-01T00:00:00Z, so a publication or verification pins a time before that.

The `conformance_trust_fixtures` test of `pos-conformance` rebuilds both records from the
seeds and fails when a checked-in byte differs. To regenerate, run from this directory (the
root keys are the public keys of the report-signing, evaluator-release and history-signing
seeds, so the operator seed is the only private key the command reads):

```text
sign-conformance-report draft-snapshot --out conformance-test-only.tps1
sign-conformance-report trust-policy --snapshot conformance-test-only.tps1 \
  --operator-key operator.seed \
  --report-key d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737 \
  --evaluator-key a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0 \
  --history-key d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48 \
  --policy-id conformance-test-only --minimum-protocol-version 1.0.0 \
  --valid-through 2030-01-01T00:00:00Z --out conformance-test-only.ctp1
```

The command refuses to overwrite an existing output file. Sign a report with
`sign-conformance-report report ... --key report-signing.seed` and an evaluator release with
`sign-conformance-report evaluator-release ... --key evaluator-release.seed`.
