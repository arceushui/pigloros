# Conformance trust fixtures (test only)

These files are repository test fixtures. They carry no authority, and a report signed or
admitted with them is never Stable and never organizationally independent: every such
report is Local-relaxation engineering evidence, Candidate-only.

- `report-signing.seed`, `evaluator-release.seed`, `operator.seed`: public, deterministic
  Ed25519 seeds (64 lowercase hex digits). They are not secrets. The first signs report
  attestations, the second signs evaluator releases, the third signs the trust policy.
- `conformance-test-only.tps1`: the Draft trust policy snapshot the materialized bundles
  carry.
- `conformance-test-only.ctp1`: the CTP1 trust policy (epoch 1, no predecessor) that admits
  the report-signing and evaluator-release keys, bound to that snapshot and signed with the
  operator seed. The policy and the snapshot are valid through 2030-01-01T00:00:00Z, so a
  publication or verification pins a time before that.

The `conformance_trust_fixtures` test of `pos-conformance`
rebuilds both records from the seeds and fails when a checked-in byte differs. To regenerate,
run from the repository root:

```text
sign-conformance-report draft-snapshot --out conformance-test-only.tps1
sign-conformance-report trust-policy --snapshot conformance-test-only.tps1 \
  --operator-key operator.seed --report-key report-signing.seed \
  --evaluator-key evaluator-release.seed --policy-id conformance-test-only \
  --minimum-protocol-version 1.0.0 --valid-through 2030-01-01T00:00:00Z \
  --out conformance-test-only.ctp1
```

Sign a report with `sign-conformance-report report ... --key report-signing.seed` and an
evaluator release with `sign-conformance-report evaluator-release ... --key
evaluator-release.seed`.
