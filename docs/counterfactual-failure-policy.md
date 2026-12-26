# Counterfactual failure policy v1

This is the failure-policy document of the deterministic execution profiles
`deterministic-local-v1` and `deterministic-air-gapped-v1`. Under the
ADR-104 amendment for deterministic EPF1 tuples (D4b), each profile's EPF1
record will name it in one `failure-policy-v1:` entry of `artifact_rules`,
whose value is the BLAKE3 of this file's exact bytes, with no domain prefix;
the dossiers of both profiles will name this file by path, Git blob ID and
BLAKE3; and the Air-Gapped bundle will carry the same bytes as a closure
member. From then on any change to this file, including whitespace, is a new
digest and therefore a new EPF1 for both profiles.

The document states which failures stop a Fork run, what each failure leaves
committed, and how the failure is recorded. It describes the counterfactual
engine in `crates/pos-runtime/src/counterfactual/` (`coordinator.rs` for
admission, `suffix.rs` for the suffix) and the Gateway member step in
`apps/piglor-gateway/src/executor/counterfactual/run.rs`, with the records of
`crates/pos-conformance/src/counterfactual/result.rs` (`CFR1`) and
`apps/piglor-gateway/src/executor/counterfactual/records.rs` (`CMR1`,
`CTM1`).

No WorldCut meter is installed. PiglorOS does not measure or limit the CPU use
of in-process Plugin calls in this release. WorldCuts are refused.

## 1 Stages of one member

One member of a Fork or Ensemble claim is one Fork run. It passes through
these steps, each of which may fail:

1. **Dry run** (`MemberExecutionV1::declare`): derives the first generation's
   frontier and facts over the Fork's inherited prefix. It stages every Tick
   from the candidate frontier Tick through the plan horizon with the staging
   step that admission and the suffix use. It writes nothing.
2. **Publication** (`MemberExecutionV1::publish`): publishes those facts on
   the Fork, as a store write of its own.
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

- **Publication is its own write.** The member step publishes the facts
  before it calls admission. If admission then rejects, or a later step fails,
  the published facts stay on the Fork.
- **Admission is one write.** Admission makes exactly one store write, which
  commits `RCF1`, `SIV1`, one generation increment, the invalid-artifact
  index, the eviction set and the first Tick as one transaction. When the
  admission call rejects before that write, the call commits nothing. The
  store rechecks the Fork
  head, plan digest, dependency-graph digest, prior generation and the trust,
  revocation and erasure epochs inside the transaction; a mismatch is
  `InvalidationConflict` and commits nothing.
- **Each later Tick is one write.** A later Tick's Events, its checkpoint
  Event (the Tick's `RCP1`) and its dependency record are appended as one
  atomic batch. A Tick that fails to stage, is stale or whose append the store
  rejects commits nothing. Ticks committed before it stay committed. The
  first Tick, committed by admission, has no checkpoint Event; its `RCP1` is
  re-derived from its committed Events on every call.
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
- **A later call recovers from committed state alone.** Recovery walks the
  committed Ticks in the Event Store after the `SIV1` commit coordinate,
  re-derives the first Tick's `RCP1`, verifies each later Tick's chained state
  against its committed `RCP1`, rebuilds the generation's carry from its
  stored dependency rows, and resumes after the last checkpoint. Any of these
  reads can fail. A retry that succeeds produces the same checkpoints and
  result as an uninterrupted run. A committed range that does not match the
  generation is `RecoveryMismatch`.

## 3 Tick failures: sealed `Failed` results

The first failed Tick stops the suffix. The engine seals a `CFR1` with
terminal state `Failed`, whose committed range ends at the last committed
Tick, so the suffix stays explicitly incomplete. The engine returns the
sealed `CFR1` to the caller and does not persist it. The failure is reported as a
`CounterfactualSuffixFailureV1` with this `CFR1` terminal error code:

| Tick failure | `CFR1` terminal code |
|---|---|
| `InvalidationConflict` (stale Tick basis: newer generation, moved Fork head or changed published fact) | `InvalidationConflict` |
| `AtomicCommitFailed` (the store rejected or failed the append for a reason other than a stale mode binding, or its unknown outcome is proven uncommitted) | `AtomicCommitFailed` |
| `DependencyGraphIncomplete` (under the `Reject` policy a step node of a steps-form Tick declares no input) | `DependencyGraphIncomplete` |
| `PluginFailure` (the stager failed) | `PluginFailure` |
| `StagedTickRejected` (empty, malformed or oversized staged batch) | `PluginFailure` |
| `ReservedEventType` (a staged draft uses the checkpoint Event type) | `PluginFailure` |
| `DependencyDeclarationRejected` | `PluginFailure` |
| `DriverDeclarationRejected` | `PluginFailure` |
| `FrontierBindingMismatch` (a steps-form Tick records an Intervention no declared node consumes) | `PluginFailure` |

**Stale mode binding.** A later-Tick append that the store refuses with
`ModeBindingStale` is not a Tick failure: the call returns the call error
`Store(ModeBindingStale)`, seals no `CFR1` and commits nothing of that Tick,
and the member step answers `StaleStop` (section 6). Every other store error
the append returns, except `OutcomeUnknown` (section 2), whatever its cause (for example `ForkNotFound` or an
erasure fence refusal), is the Tick failure `AtomicCommitFailed`, with a
sealed `Failed` result, and the member step answers `Retry`, then
`InputDeletedIfErased`.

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
`TickOutcomeUnknown`, `CommittedHeadMismatch`, `ClassifiedProvenance`, a stale
mode binding on a later-Tick append and a `Store` fault while a later Tick is
staged may follow Ticks the same call already committed; those Ticks stay committed and the next call recovers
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

An admission call that returns a `CounterfactualAdmissionErrorV1` commits
nothing, except `CommitOutcomeUnknown`, whose outcome is open until the
recovery read answers. The facts published before the call stay on the Fork
(section 2). Admission checks run in a fixed order and return the first failure:
plan, Intervention authority and consent, execution profile and trust policy,
Scenario Room, Plugin composition, frozen artifacts, replay claim, Fork basis
and parent cut, plan digest and epochs, dependency graph and frontier,
invalidation, first-Tick staging, and then the one commit. The Fork's append
authority is not a check: it selects whether that commit goes through the
generic or the classified store seam, and a member's Fork is always generic.

## 5 Unknown dependency edges

The plan's `unknown_edge_policy` decides how an unresolvable dependency edge
is handled:

- **`Reject`**: in a steps-form Tick, a step node that declares no input
  refuses the Tick as `DependencyGraphIncomplete`, at admission and in every
  later Tick. At admission, a required direct dependency edge missing from the
  dependency graph is also `DependencyGraphIncomplete`; the member step gets
  this one from the dry run, which derives the frontier that admission is then
  given. The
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

**Store errors** (`CounterfactualStoreErrorV1`, from the engine or from the
member step's own store calls).

| Error | Step answer |
|---|---|
| `StorageFailure` or `OutcomeUnknown` | `Retry`, then `TemporarilyUnavailable` (retryable) |
| `ModeBindingStale` | `StaleStop` |
| `ForkNotFound` | `Terminal(InputDeletedIfErased)` |
| any other store error | `Terminal(InternalSafeFailure)` |
| a sealed `CFR1` that does not decode | `Terminal(InternalSafeFailure)` |

**Core read errors that reach the member step directly.** Only the member
step's own reads return a `CoreError` to it: the Fork ancestry read and the
parent-prefix read, made each time the step builds its stager (dry run,
admission and every suffix step).

| Error | Step answer |
|---|---|
| `ModeBindingStale` | `StaleStop` |
| `TimelineNotFound` | `Terminal(InputDeletedIfErased)` |
| `ErasureAccessFrozen` | `Terminal(InputDeleted)` |
| `Storage`, `StorageOutcomeUnknown`, `ErasureContainmentUnavailable` | `Retry`, then `TemporarilyUnavailable` (retryable) |
| read-bound errors (`PayloadTooLarge`, `EventMetadataTooLarge`, `ReadBytesTooLarge`, `ReadTimeTooLarge`, `ForkDepthTooLarge`) | `Terminal(CounterfactualIncomplete)` |
| any other core error | `Terminal(InternalSafeFailure)` |

A parent-prefix read that returns fewer Events than the plan's parent cut
`Seq` ends `Terminal(CounterfactualIncomplete)`.

Some of the engine's own reads turn every `CoreError` into store
`StorageFailure`, so they answer `Retry`, then `TemporarilyUnavailable`
(retryable), whatever the core error was: the recovery Event pages, the parent
cut check, admission's read of the Fork Timeline, and the factual-prefix reads
made while a Tick is staged. A single Event larger than one recovery page is
such a failed read. The carry rebuild and the other dependency-page reads keep
their store error, which answers as in the store error table above.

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
| `Store(ModeBindingStale)`, including from a later-Tick append | `StaleStop` |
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

**Consent.** The Drivers of a member stage drafts through the Fork's consent
gate (`ForkConsentGateV1`). It permits a draft only for an entity in its
permitted set, and refuses every draft once the worker records that either
claimed consent no longer stands. A refused draft fails the Drivers' step, so
the stager fails: in the dry run or at admission this is the admission error
`PluginFailure`, and in a later Tick it is the Tick failure `PluginFailure`
with a sealed `Failed` result. Both answer
`Terminal(CounterfactualIncomplete)`.

**Where staging failures surface first.** The dry run stages every Tick through
the horizon, so a stager failure, a consent refusal or an input-free step node
under `Reject` that it meets ends the member there, before a generation
exists, even when the Tick concerned is a late one. Admission and later Ticks
can still meet such a failure afterwards, for example when a consent stops
standing.

## 7 How a member's end is recorded

The records and their codecs exist, but at this head nothing outside tests
builds a member result or appends a terminal marker. The rules below that name
ADR-146 are accepted decisions (ADR-146 D7 and D15, and its amendment on the
record wire layouts) that are not yet implemented.

**Member result (`CMR1`).** Each member's result records one state, and the
decoder refuses a record whose fields disagree with it:

| State | Present | Absent | Optional |
|---|---|---|---|
| `complete` | Fork Timeline, generation, last committed Tick, suffix digest, `CFR1` digest, Fork provenance | failure | none |
| `incomplete` | Fork Timeline, generation, failure, Fork provenance; the last committed Tick, except for the closed-composition end | suffix digest | `CFR1` digest; the last committed Tick of the closed-composition end |
| `failed` | failure | generation, last committed Tick, suffix digest, `CFR1` digest, Fork provenance | Fork Timeline |

The failure is a lower-case kebab-case code of at most 64 bytes and a
`retryable` flag. The closed-composition end is the end that a Gateway running
without a Local erasure composition gives, at startup, to an unfinished member
whose generation has committed (ADR-146 D11; not yet implemented). The decoder
recognizes it as an `incomplete` result with no `CFR1` digest and the
non-retryable code `temporarily-unavailable`.

**Which state a member ends in (ADR-146 D7 and D15; not yet implemented).** A
member ends `failed` when no generation of it committed. It ends `incomplete`
when a generation committed and the run stopped, or when the suffix sealed a
`Completed` `CFR1` that failed the recorded-graph check (section 1, step 5).
`complete` needs a `Completed` `CFR1` through the horizon whose recorded
dependency graph passed that check. A dependency-graph digest conflict is never
retried and ends `counterfactual-incomplete`: `failed` from admission,
`incomplete` from a suffix step or a failed suffix Tick (ADR-146 erratum on the
graph digest conflict). For a failure that section 6 describes, the failure
code follows section 6; a worker stop and the closed-composition end are not
such failures.

**Terminal marker (`CTM1`).** The terminal marker of a claim on the host
Timeline holds the claim's Event ID, the terminal state (`complete`,
`incomplete` or `failed`) and an optional code. The decoder refuses a code on
a `complete` marker. Under ADR-146 (not yet implemented), the state is the
member's state for a Fork claim and the state derived from all members for an
Ensemble claim, except that the marker of an erased claim, or of a claim with a
corrupt claim, content or result record, is `failed` whether or not a
generation committed. A claim is erased when its actor root or content Event is
erased, or when the startup rebuild finds its parent erased. A corrupt marker
record also ends its claim, and no second marker is written. A code is present
only for an erased claim (`input-deleted`), a consent stop (`revoked`
or `consent-invalid`) or a corrupt record (`internal-safe-failure`). Every
other end, including a failure of section 6, leaves the code null: a member that
ends with an `input-deleted` answer while its claim is not erased does not put
that code in the marker.

## 8 What this document does not fix

- The worker's retry bound, how attempts are counted against it, and backoff
  durations.
- Stops decided by the worker around the member step rather than by the
  engine or the member step, for example: failures to lend the store or create
  the Fork, a restart when the revocation epoch moved, the profile and plan check before the Fork is
  created, the consent codes a claim ends with when consent is revoked or
  invalid, and a claim that ends `input-deleted` or as corrupt.
- The wire spelling of each failure code. Section 6 names the codes by their
  `FailureCodeV1` variants.
