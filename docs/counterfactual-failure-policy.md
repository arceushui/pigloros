# Counterfactual failure policy v1

This is the failure-policy document of the deterministic execution profiles
`deterministic-local-v1` and `deterministic-air-gapped-v1`. Under the
ADR-104 amendment for deterministic EPF1 tuples (D4b), each profile's EPF1
record names it in one `failure-policy-v1:` entry of `artifact_rules`, whose
value is the BLAKE3 of this file's exact bytes, with no domain prefix; the
dossiers of both profiles name this file by path, Git blob ID and BLAKE3; and
the Air-Gapped bundle carries the same bytes as a closure member. Any change
to this file, including whitespace, is a new digest and therefore a new EPF1
for both profiles.

The document states which failures stop a Fork run, what each failure leaves
committed, and how the failure is recorded. It describes the counterfactual
engine in `crates/pos-runtime/src/counterfactual/` (`coordinator.rs` for
admission, `suffix.rs` for the suffix) and the Gateway member step in
`apps/piglor-gateway/src/executor/counterfactual/run.rs`, with the records of
`crates/pos-conformance/src/counterfactual/result.rs` (`CFR1`) and
`apps/piglor-gateway/src/executor/counterfactual/records.rs` (`CMR1`,
`CTM1`).

## 1 Stages of one member

One member of a Fork or Ensemble claim is one Fork run. It passes through
these steps, each of which may fail:

1. **Dry run** (`MemberExecutionV1::declare`): derives the first generation's
   frontier and facts over the Fork's inherited prefix. It writes nothing.
2. **Publication** (`MemberExecutionV1::publish`): publishes those facts on
   the Fork.
3. **Admission** (`MemberExecutionV1::admit`): validates the plan and commits
   the generation with its first recomputation Tick.
4. **Suffix steps** (`MemberExecutionV1::suffix_step`): commit at most a Tick
   budget of later Ticks per call, until the plan horizon or the first failed
   Tick.
5. **Recorded-graph check** (`MemberExecutionV1::verify_recorded_graph`):
   after a `Completed` result, checks that the generation's recorded
   dependency graph still has the digest the Fork's persisted basis
   published.

## 2 What a failure leaves committed

- **Admission is one write.** Admission makes exactly one store call, which
  commits `RCF1`, `SIV1`, one generation increment, the invalid-artifact
  index, the eviction set and the first Tick as one transaction. Every
  rejection before that call commits nothing. The store rechecks the Fork
  head, plan digest, dependency-graph digest, prior generation and the trust,
  revocation and erasure epochs inside the transaction; a mismatch is
  `InvalidationConflict` and commits nothing.
- **Each later Tick is one write.** A later Tick's Events, its checkpoint
  Event (the Tick's `RCP1`) and its dependency record are appended as one
  atomic batch. A Tick that fails to stage, is stale or whose append the store
  rejects commits nothing. Ticks committed before it stay committed.
- **Unknown outcomes are resolved by reading, never by guessing.**
  - At admission, an `OutcomeUnknown` commit is resolved by the store's
    recovery read of the generation receipt: this command's receipt is
    success, another invalidation's receipt is
    `InvalidationConflict(PriorGeneration)`, and no receipt means nothing
    committed (`Store(StorageFailure)`). If the recovery read fails, the error
    is `CommitOutcomeUnknown`; admission is then never repeated blindly, only
    the recovery read is.
  - In the suffix, an `OutcomeUnknown` append is resolved with the persisted
    basis. If it still equals the Tick basis, the Tick did not commit and
    fails as `AtomicCommitFailed`. Otherwise the Tick may have committed: the
    call returns `TickOutcomeUnknown` and seals no `CFR1`.
- **A later call recovers from the Event Store alone.** Recovery walks the
  committed Ticks after the `SIV1` commit coordinate, verifies each Tick's
  chained state against its committed `RCP1`, and resumes after the last
  checkpoint. A retry that succeeds produces the same checkpoints and result
  as an uninterrupted run. A committed range that does not match the
  generation is `RecoveryMismatch`.

## 3 Tick failures: sealed `Failed` results

The first failed Tick stops the suffix. The engine seals a `CFR1` with
terminal state `Failed`, whose committed range ends at the last committed
Tick, so the suffix stays explicitly incomplete. The failure is reported as a
`CounterfactualSuffixFailureV1` with this `CFR1` terminal error code:

| Tick failure | `CFR1` terminal code |
|---|---|
| `InvalidationConflict` (stale Tick basis: newer generation, moved Fork head or changed published fact) | `InvalidationConflict` |
| `AtomicCommitFailed` (the store rejected or failed the append, or its unknown outcome is proven uncommitted) | `AtomicCommitFailed` |
| `DependencyGraphIncomplete` (under the `Reject` policy a staged step node declares no input) | `DependencyGraphIncomplete` |
| `PluginFailure` (the stager failed) | `PluginFailure` |
| `StagedTickRejected` (empty, malformed or oversized staged batch) | `PluginFailure` |
| `ReservedEventType` (a staged draft uses the checkpoint Event type) | `PluginFailure` |
| `DependencyDeclarationRejected` | `PluginFailure` |
| `DriverDeclarationRejected` | `PluginFailure` |
| `FrontierBindingMismatch` (an Intervention no declared node consumes) | `PluginFailure` |

The failing coordinate is the first uncommitted Tick at scheduler position
`0`, without an artifact digest, except for `DependencyGraphIncomplete`, which
names the input-free step node by its scheduler position and artifact digest.

**Replay claim of an incomplete result.** A `Completed` result keeps the
plan's replay claim. A `Failed` result weakens `Exact` and
`ExactAuthoritativeWithRedactedViews` to `StructuralOnly`; every other claim
is kept unchanged.

**No safe stop.** `CFR1` defines the terminal state `SafeStopped`, but the
engine seals no `SafeStopped` result: a run ends `Completed` or `Failed`, or
stops without a sealed result (section 4).

## 4 Call errors: no sealed result

A suffix call that returns a `CounterfactualSuffixErrorV1` seals no `CFR1`.
`TickOutcomeUnknown`, `CommittedHeadMismatch`, `ClassifiedProvenance` and a
`Store` fault while a later Tick is staged may follow Ticks the same call
already committed; those Ticks stay committed and the next call recovers
them. Every other suffix error is detected before any Tick is staged and
commits nothing:

- `Plan` (invalid CFP1 plan), `SuffixTooLong` (more Ticks than one `CFR1` can
  checkpoint), `InvalidResultIdentity` (zero result ID or evaluator identity
  digest), `PlanMismatch`, `ParentCutNotFound`, `RecoveryMismatch`,
  `InvalidationConflict` (an already complete generation is stale; its result
  is not re-emitted), any other `Store` fault, and `ArtifactEncoding`. Every
  input of `RCP1` and `CFR1` is validated before the first Tick is staged, so
  `ArtifactEncoding` is not expected after it; were it to occur, Ticks the
  call already committed would stay committed and the next call would recover
  them.

An admission error (`CounterfactualAdmissionErrorV1`) commits nothing, except
`CommitOutcomeUnknown`, whose outcome is open until the recovery read
answers. Admission checks run in a fixed order and return the first failure:
plan, append authority, Intervention authority and consent, execution profile
and trust policy, Scenario Room, Plugin composition, frozen artifacts, replay
claim, Fork basis and parent cut, plan digest and epochs, dependency graph and
frontier, invalidation, first-Tick staging, and then the one commit.

## 5 Unknown dependency edges

The plan's `unknown_edge_policy` decides how an unresolvable dependency edge
is handled:

- **`Reject`**: a staged step node that declares no input refuses the Tick
  as `DependencyGraphIncomplete`, at admission and in every later Tick. The
  global frontier must lie between the plan's first Tick and the earliest
  Intervention's effective Tick; otherwise admission is `FrontierOutOfRange`.
- **`FullSuffixFromCut`**: the global frontier must be the plan's first Tick
  at scheduler position `0`; otherwise admission is `FrontierOutOfRange`. The
  `SIV1` reason is `UnknownEdgeFallback`.

## 6 How the member step answers a failure

Each failure maps to one `StepFailureV1`, which tells the worker what to do
next:

- **`Retry { then }`**: call the same step again, up to the worker's retry
  bound, then end the member with `then`.
- **`Restart { then }`**: start a new attempt from the guarded read (fresh
  epochs, a new dry run, publication and admission), up to the worker's retry
  bound, then end the member with `then`.
- **`ResolvePending { pending, then }`**: repeat only the recovery read of an
  admission whose outcome is unknown, up to the worker's retry bound, then end
  the member with `then`. Admission is never repeated while its outcome is
  unknown. A pending commit known not to have landed restarts the attempt.
- **`StaleStop`**: the store's mode binding is stale: write nothing and stop
  the process.
- **`Terminal(answer)`**: the member ends with `answer`.

An answer is a closed failure code with a `retryable` flag, or
`InputDeletedIfErased`, which ends the member `input-deleted` when its Fork
Timeline or parent is erased and `internal-safe-failure` otherwise. Every
code below is non-retryable unless marked retryable.

**Store and read errors.**

| Error | Step answer |
|---|---|
| store `StorageFailure` or `OutcomeUnknown` | `Retry`, then `TemporarilyUnavailable` (retryable) |
| store `ModeBindingStale`, core `ModeBindingStale` | `StaleStop` |
| store `ForkNotFound`, core `TimelineNotFound` | `Terminal(InputDeletedIfErased)` |
| core `ErasureAccessFrozen` | `Terminal(InputDeleted)` |
| core `Storage`, `StorageOutcomeUnknown`, `ErasureContainmentUnavailable` | `Retry`, then `TemporarilyUnavailable` (retryable) |
| core read-bound errors (`PayloadTooLarge`, `EventMetadataTooLarge`, `ReadBytesTooLarge`, `ReadTimeTooLarge`, `ForkDepthTooLarge`) | `Terminal(CounterfactualIncomplete)` |
| any other store or core error | `Terminal(InternalSafeFailure)` |
| a sealed `CFR1` that does not decode | `Terminal(InternalSafeFailure)` |

**Invalidation conflicts** (`conflict_answer`): `ErasureEpoch` is
`InputDeleted`; `TrustEpoch` is `IncompatibleProfile`;
`DependencyGraphDigest` is `CounterfactualIncomplete`, because the dry run no
longer describes the store; `LogicalHead`, `PlanDigest`, `PriorGeneration`
and `RevocationEpoch` are `AppendConflict` (retryable).

**Admission errors.**

| Error | Step answer |
|---|---|
| `Store` | as the store error above |
| `InvalidationConflict(DependencyGraphDigest)` | `Terminal(CounterfactualIncomplete)` |
| any other `InvalidationConflict` | `Restart`, then the conflict's answer |
| `CommitOutcomeUnknown` | `ResolvePending`, then `TemporarilyUnavailable` (retryable) |
| `ParentCutNotFound` | `Terminal(InputDeletedIfErased)` |
| `IncompatibleExecutionProfile`, `TrustPolicyMismatch`, `PluginCompositionMismatch` | `Terminal(IncompatibleProfile)` |
| `FrozenArtifactMissing` | `Terminal(ArtifactMissing)` |
| `FrozenArtifactDigestMismatch` | `Terminal(ArtifactUntrusted)` |
| `ReplayClaimInsufficient` | `Terminal(ReplayClaimInsufficient)` |
| `UnauthorizedIntervention` | `Terminal(Unauthorized)` |
| `ConsentInvalid` | `Terminal(ConsentInvalid)` |
| `DependencyGraphIncomplete` | `Terminal(DependencyGraphIncomplete)` |
| `UnknownDependencyEdge`, `DependencyGraphInvalid`, `Frontier`, `FrontierBindingMismatch`, `FrontierOutOfRange`, `Invalidation`, `PluginFailure`, `StagedTickRejected`, `ReservedEventType`, `DependencyDeclarationRejected`, `DriverDeclarationRejected` | `Terminal(CounterfactualIncomplete)` |
| any other admission error | `Terminal(InternalSafeFailure)` |

The recovery read of a pending admission answers a commit known not to have
landed (`Store(StorageFailure)`) with `Restart`, then
`TemporarilyUnavailable` (retryable); its other errors map as above.

**Suffix call errors.**

| Error | Step answer |
|---|---|
| `ParentCutNotFound` | `Terminal(InputDeletedIfErased)` |
| `InvalidationConflict` | `Terminal`, the conflict's answer |
| `Store` | as the store error above |
| `TickOutcomeUnknown` | `Retry`, then `TemporarilyUnavailable` (retryable) |
| any other suffix error | `Terminal(InternalSafeFailure)` |

**Tick failures of a sealed `Failed` result.**

| Tick failure | Step answer |
|---|---|
| `InvalidationConflict` | `Terminal`, the conflict's answer |
| `DependencyGraphIncomplete` | `Terminal(DependencyGraphIncomplete)` |
| `AtomicCommitFailed` | `Retry`, then `InputDeletedIfErased` |
| any other Tick failure | `Terminal(CounterfactualIncomplete)` |

**Dry run and recorded-graph check.** The dry run ends
`CounterfactualIncomplete` when no candidate Tick's derived frontier starts at
the Tick it declared. The recorded-graph check maps a store error of its reads
as above, and ends `CounterfactualIncomplete` for any other error of the
recorded read or when the recorded digest differs from the published one.

## 7 How a member's end is recorded

**Member result (`CMR1`).** Each member's result records one state, and the
decoder refuses a record whose fields disagree with it:

| State | Present | Absent |
|---|---|---|
| `complete` | Fork Timeline, generation, last committed Tick, suffix digest, `CFR1` digest, Fork provenance | failure |
| `incomplete` | Fork Timeline, generation, failure, Fork provenance; the last committed Tick, except for the closed-composition end | suffix digest |
| `failed` | failure | generation, last committed Tick, suffix digest, `CFR1` digest, Fork provenance |

The failure is a lower-case kebab-case code of at most 64 bytes and a
`retryable` flag. The closed-composition end is an `incomplete` result with no
`CFR1` digest and the non-retryable code `temporarily-unavailable`.

**Terminal marker (`CTM1`).** The terminal marker of a claim on the host
Timeline holds the claim's Event ID, the terminal state (`complete`,
`incomplete` or `failed`) and an optional code. A `complete` marker carries
no code.

## 8 What this document does not fix

- The worker's retry bound and backoff durations.
- The wire spelling of each failure code. Section 6 names the codes by their
  `FailureCodeV1` variants.
