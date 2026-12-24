//! The reset core (I208's reset bullet, I209, I214): its refusals in order,
//! the successor ledger it commits and the shares it re-arms, with the
//! evidence of the reasons it clears already expired.

use std::collections::BTreeMap;
use std::time::Duration;

use pos_core::community_lifecycle::{
    community_recipient_identity_digest_v1, CommunityArtifactOperationV1,
    CommunityAuthorityEvidenceV1, CommunityAuthorityViewRowV1, CommunityCopyHolderV1,
    CommunityCopyInventoryV1, CommunityCopyStateV1, CommunityCurrentViewV1, CommunityDecisionRowV1,
    CommunityDurableProfileV1, CommunityLifecycleErrorV1 as Error, CommunityMetadataEnvelopeV1,
    CommunityMetadataPolicyV1, CommunityMetadataSchemaV1, CommunityMetadataScopeInputV1,
    CommunityMetadataScopeV1, CommunityPassKeyV1, CommunityQuarantineControlV1,
    CommunityQuarantineDispositionV1, CommunityQuarantineKeyV1, CommunityQuarantineOutcomeInputV1,
    CommunityQuarantineOutcomeV1, CommunityQuarantineReasonEvidenceV1 as Evidence,
    CommunityQuarantineReasonV1 as Reason, CommunityQuarantineRevisionV1,
    CommunityReservationInputV1, CommunityScopeMembersV1, CommunitySharedCountsV1,
    COMMUNITY_ERASURE_TARGET_LINE_V1, COMMUNITY_MAXIMUM_STORE_KEYS_V1,
};
use pos_core::{ArtifactDataClassV1, AuthorityTrustRootSealV1, Hash, ImplementationKeyV1};
use pos_crypto::plugin_trust::ValidatedPluginManifestProjectionV1;

use super::provision::ordered_rows;
use super::{
    reset_room, CommunityQuarantineResetCallV1, CommunityResetTrustEvidenceV1, ResetPreparedV1,
    StagedResetV1,
};
use crate::community::erasure_budget::{
    CommunityErasureBudgetPortV1, CommunityPendingReservationV1,
};
use crate::community::lifecycle_authority::{
    CommunityAdministrativeOperationV1, CommunityAdministrativeRequestV1,
};
use crate::community::pass_record::{
    CommunityPassRecordV1, CommunityPassStatusV1, CommunityReservedPassV1,
};
use crate::community::quarantine::evidence::{metadata_key, MetadataFactsV1};
use crate::community::quarantine::{
    CommunityQuarantineReceiptV1, QuarantineLedgerV1, QuarantineReasonStateV1, RetainedControlV1,
};
use crate::community::store_domain::CommunityStoreDomainV1;
use crate::community::vault::VaultKeyV1;
use crate::community::{
    CommunityDomainBindingV1, CommunityLifecycleAuthorityV1, CommunityMetadataAuthorityV1,
    CommunityQuarantineContextV1, MemoryCommunityDomainV1,
};
use crate::community_initialization_fixture::{
    hash, metadata_authority, metadata_registry, profile_until, target, Fallible, QuarantineCase,
    Revocation, DATA_LEAF, ENTRIES, EXPIRES, GENERATION, HORIZON, INSTALLED_CATALOGUE,
    METADATA_LEAF, NATIVE_PROFILE, NOW, RECIPIENT,
};
use crate::erasure_budget_rows::{community_rows, erasure_row};
#[cfg(target_os = "linux")]
use crate::plugin_trust_registry::PluginTrustPolicyRegistryV1;
use crate::plugin_trust_registry_fixtures::{release_one, spec, tps_after, Material, Spec};

/// The trust-root seal of the test composition.
const SEAL: AuthorityTrustRootSealV1 = AuthorityTrustRootSealV1::for_composition_root();

type TestResult = Fallible<()>;

/// The ledger head the seeded quarantine holds.
const HEAD: Hash = Hash::from_bytes([0x93; 32]);

/// The control identity of the reset.
const CONTROL: [u8; 16] = [0x50; 16];

/// What one reset claims; each field may be varied.
#[derive(Clone)]
struct Claim {
    control: [u8; 16],
    ledger: Hash,
    reasons: Vec<Evidence>,
    generation: [u8; 16],
    head: Option<Hash>,
}

/// What one reset call varies besides its claim: the administrative leaf,
/// the FAE1 expiry and whether the trust histories are the member's.
#[derive(Clone)]
struct Setup {
    leaf: Hash,
    expires: u64,
    histories: bool,
    /// The metadata authority's leaf grant the policy names, if not the
    /// installed one.
    metadata_leaf: Option<Hash>,
    /// The metadata horizon the policy names, if not the installed one.
    metadata_not_after: Option<u64>,
    /// The stable entry the call names.
    entry: &'static str,
}

impl Setup {
    /// The call of the reset grant's holder with the member's histories.
    const fn standard() -> Self {
        Self {
            leaf: DATA_LEAF,
            expires: EXPIRES,
            histories: true,
            metadata_leaf: None,
            metadata_not_after: None,
            entry: ENTRIES[0],
        }
    }

    fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }
}

/// The reasons the seeded ledger holds: a trap, then a revocation.
fn held() -> Vec<Evidence> {
    vec![
        Evidence {
            reason: Reason::Trapped,
            failure_evidence_digest: hash(0x94),
        },
        Evidence {
            reason: Reason::Revoked,
            failure_evidence_digest: hash(0x95),
        },
    ]
}

impl Claim {
    /// The claim that resets the seeded ledger.
    fn of_seeded() -> Self {
        Self {
            control: CONTROL,
            ledger: HEAD,
            reasons: held(),
            generation: GENERATION,
            head: None,
        }
    }

    fn with(mut self, change: impl FnOnce(&mut Self)) -> Self {
        change(&mut self);
        self
    }
}

/// The CQK1 digest of the first roster entry.
fn member_key(case: &QuarantineCase) -> Fallible<Hash> {
    Ok(CommunityQuarantineKeyV1::new(target(), ENTRIES[0], &case.roster.implementation)?.digest())
}

/// An initialized domain with the first member's ledger seeded: both
/// reasons, evidence that expired long ago, and the revocation's `F_q` share
/// spent. The registry is evaluated at UTC second 0 and Tick 0, the
/// coordinates a reset evaluates at under the fixture's wall.
fn seeded(revocation: Revocation) -> Fallible<QuarantineCase> {
    seeded_expiring(revocation, EXPIRES)
}

/// [`seeded`] under a metadata owner whose authentication expires at
/// `metadata_expires`.
fn seeded_expiring(revocation: Revocation, metadata_expires: u64) -> Fallible<QuarantineCase> {
    let mut case = QuarantineCase::expiring(&SEAL, (revocation, true), metadata_expires)?;
    let key = member_key(&case)?;
    let domain = &mut case.domain.world.domain;
    domain.quarantine_index.insert(
        key,
        QuarantineLedgerV1 {
            head: HEAD,
            ordinal: 3,
            reasons: held(),
            evidence_not_after_micros: 1,
            states: BTreeMap::from([
                (
                    Reason::Trapped.code(),
                    QuarantineReasonStateV1 {
                        evidence_not_after_micros: 1,
                        share_spent: false,
                    },
                ),
                (
                    Reason::Revoked.code(),
                    QuarantineReasonStateV1 {
                        evidence_not_after_micros: 1,
                        share_spent: true,
                    },
                ),
            ]),
        },
    );
    domain
        .erasure_contexts
        .entry(target())
        .or_default()
        .active_pairs = 3;
    Ok(case)
}

/// The FAE1 of `claim`'s reset, or none for a control identity the request
/// derivation refuses.
fn credential(case: &QuarantineCase, claim: &Claim, setup: &Setup) -> Fallible<Vec<u8>> {
    Ok(CommunityAdministrativeRequestV1::derive(
        &CommunityAdministrativeOperationV1::QuarantineReset {
            timeline: target(),
            control_operation_id: claim.control,
        },
    )
    .ok()
    .map(|request| case.domain.world.credential_until(request, setup.expires))
    .transpose()?
    .unwrap_or_default())
}

/// The metadata policy the call names: the installed one, or with the
/// leaf grant `setup` replaces.
fn metadata_policy(case: &QuarantineCase, setup: &Setup) -> Fallible<CommunityMetadataPolicyV1> {
    let mut input = *case.domain.policy.as_input();
    input.metadata_authority_leaf_grant = setup
        .metadata_leaf
        .unwrap_or(input.metadata_authority_leaf_grant);
    input.metadata_not_after_micros = setup
        .metadata_not_after
        .unwrap_or(input.metadata_not_after_micros);
    Ok(CommunityMetadataPolicyV1::new(input)?)
}

/// The trust histories `setup` presents: the member's, or none.
fn histories<'a>(material: &'a Material, setup: &Setup) -> (Vec<&'a [u8]>, Vec<&'a [u8]>) {
    if setup.histories {
        material.histories()
    } else {
        (Vec::new(), Vec::new())
    }
}

/// The FAE1 and the manifest projection of the reset call.
fn call_evidence(
    case: &QuarantineCase,
    claim: &Claim,
    setup: &Setup,
) -> Fallible<(Vec<u8>, ValidatedPluginManifestProjectionV1)> {
    Ok((credential(case, claim, setup)?, release_one().projection()?))
}

/// The quarantine context of `profile` under `policy`.
fn context_of<'a>(
    profile: &'a CommunityDurableProfileV1<'a>,
    policy: &'a CommunityMetadataPolicyV1,
) -> CommunityQuarantineContextV1<'a> {
    CommunityQuarantineContextV1 {
        profile,
        binding: CommunityDomainBindingV1 {
            metadata_policy: policy,
            installed_catalogue_digest: INSTALLED_CATALOGUE,
            native_profile_digest: NATIVE_PROFILE,
        },
    }
}

/// The trust evidence of `histories` and `projection`.
fn trust_evidence_of<'a>(
    histories: &'a (Vec<&'a [u8]>, Vec<&'a [u8]>),
    projection: &'a ValidatedPluginManifestProjectionV1,
) -> CommunityResetTrustEvidenceV1<'a> {
    CommunityResetTrustEvidenceV1 {
        ptr1_histories: &histories.0,
        prv1_histories: &histories.1,
        projection,
    }
}

/// The reset call of `claim` under `setup`, for the member `implementation`
/// whose committed head is `head`, carrying its FAE1 and `trust` evidence.
fn reset_call_of<'a>(
    (claim, setup): (&'a Claim, &Setup),
    (implementation, head): (&'a ImplementationKeyV1, Hash),
    (credential, trust_evidence): (&'a [u8], CommunityResetTrustEvidenceV1<'a>),
) -> CommunityQuarantineResetCallV1<'a> {
    CommunityQuarantineResetCallV1 {
        credential,
        administrative_leaf: setup.leaf,
        timeline: target(),
        stable_entry: setup.entry,
        implementation,
        control_operation_id: claim.control,
        expected_ledger_digest: claim.ledger,
        expected_reasons: &claim.reasons,
        expected_generation: claim.generation,
        expected_state_head_digest: claim.head.unwrap_or(head),
        trust_evidence,
    }
}

/// Run `run` with the installed composition and the call of `claim` under
/// `setup`.
fn with_call<T>(
    case: &mut QuarantineCase,
    claim: &Claim,
    setup: &Setup,
    run: impl FnOnce(
        &mut MemoryCommunityDomainV1,
        CommunityQuarantineContextV1<'_>,
        &mut CommunityLifecycleAuthorityV1,
        &mut CommunityMetadataAuthorityV1,
        &CommunityQuarantineResetCallV1<'_>,
    ) -> T,
) -> Fallible<T> {
    let rows = case.roster.rows()?;
    let profile = profile_until(&rows, HORIZON, hash(1), case.domain.world.catalogue)?;
    let policy = metadata_policy(case, setup)?;
    let (credential, projection) = call_evidence(case, claim, setup)?;
    let histories = histories(&case.material, setup);
    let trust = trust_evidence_of(&histories, &projection);
    let member = (&case.roster.implementation, case.head);
    let call = reset_call_of((claim, setup), member, (&credential, trust));
    let world = &mut case.domain.world;
    Ok(run(
        &mut world.domain,
        context_of(&profile, &policy),
        &mut world.authority,
        &mut case.domain.metadata,
        &call,
    ))
}

/// The reset of `claim` through the public entry.
fn reset(
    case: &mut QuarantineCase,
    claim: &Claim,
) -> Fallible<Result<CommunityQuarantineReceiptV1, Error>> {
    reset_with(case, claim, &Setup::standard())
}

/// The reset of `claim` through the public entry under `setup`.
fn reset_with(
    case: &mut QuarantineCase,
    claim: &Claim,
    setup: &Setup,
) -> Fallible<Result<CommunityQuarantineReceiptV1, Error>> {
    with_call(
        case,
        claim,
        setup,
        |domain, context, authority, metadata, call| {
            domain.reset_quarantine(&SEAL, context, authority, metadata, call)
        },
    )
}

/// Every step before the writer, whose staged commit is returned.
fn staged(case: &mut QuarantineCase, setup: &Setup) -> Fallible<StagedResetV1> {
    with_call(
        case,
        &Claim::of_seeded(),
        setup,
        |domain, context, authority, metadata, call| match domain
            .prepare_reset(context, authority, metadata, call)?
        {
            ResetPreparedV1::Staged(staged, _) => Ok(*staged),
            ResetPreparedV1::Original(_) => Err(Error::InvalidBinding),
        },
    )?
    .map_err(Into::into)
}

/// The reset of the seeded claim, with `seam` run on the domain and the
/// staged reset after `prepare_reset` (every step before the writer) and
/// before `commit_reset` (the writer).
fn reset_between(
    case: &mut QuarantineCase,
    seam: impl FnOnce(&mut MemoryCommunityDomainV1, &mut StagedResetV1),
) -> Fallible<Result<CommunityQuarantineReceiptV1, Error>> {
    with_call(
        case,
        &Claim::of_seeded(),
        &Setup::standard(),
        |domain, context, authority, metadata, call| match domain
            .prepare_reset(context, authority, metadata, call)?
        {
            ResetPreparedV1::Staged(mut staged, authenticated) => {
                seam(domain, &mut staged);
                domain.commit_reset(context, authority, metadata, (*staged, authenticated))
            }
            ResetPreparedV1::Original(receipt) => Ok(receipt),
        },
    )
}

/// The seeded ledger as the index holds it now.
fn ledger(case: &QuarantineCase) -> Fallible<&QuarantineLedgerV1> {
    Ok(case
        .domain
        .world
        .domain
        .quarantine_index
        .get(&member_key(case)?)
        .ok_or("no ledger")?)
}

/// The domain's active `(member, reason)` pairs.
fn active_pairs(case: &QuarantineCase) -> u64 {
    case.domain
        .world
        .domain
        .erasure_contexts
        .get(&target())
        .map_or(0, |context| context.active_pairs)
}

/// I209: with the evidence of both reasons long expired, a reset still
/// applies from the index alone. Its ledger and CQO1 carry the reset's own
/// metadata horizon, not the expired one, the active set is empty and the
/// retry index holds the reset.
#[test]
fn a_reset_applies_from_the_index_alone() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let inventory = case.domain.world.domain.inventory_generation;
    let receipt = reset(&mut case, &Claim::of_seeded())??;
    let current = ledger(&case)?;
    assert_eq!(current.head, receipt.selected_ledger_digest());
    assert_ne!(current.head, HEAD);
    assert_eq!(current.ordinal, 4);
    assert!(current.reasons.is_empty());
    assert!(current.states.is_empty());
    assert_eq!(current.evidence_not_after_micros, HORIZON);
    assert!(!receipt.already_quarantined);
    assert_eq!(receipt.timeline(), target());
    assert_eq!(receipt.control_operation_id(), CONTROL);
    let outcome = CommunityQuarantineOutcomeV1::from_canonical_cbor(receipt.outcome())?;
    let fields = outcome.as_input();
    assert!(matches!(
        fields.disposition,
        CommunityQuarantineDispositionV1::Applied
    ));
    assert_eq!(fields.prior_ledger_digest, Some(HEAD));
    assert_eq!(fields.selected_ledger_digest, current.head);
    assert_eq!(fields.control_request_digest, receipt.request_digest());
    assert_eq!(fields.evidence_not_after_micros, HORIZON);
    let domain = &case.domain.world.domain;
    assert!(domain
        .quarantine_controls
        .contains_key(&(target(), CONTROL)));
    assert_eq!(domain.inventory_generation, inventory + 1);
    assert!(domain
        .quarantine_controls
        .get(&(target(), CONTROL))
        .is_some_and(|retained| matches!(retained.kind, RetainedControlV1::Reset(_))));
    Ok(())
}

fn bad_reset() -> Claim {
    Claim::of_seeded().with(|c| c.control = [0; 16])
}

#[test]
fn a_reset_during_another_call_gives_15_before_the_shape() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let held = case.domain.world.domain.enter_context()?;
    assert_eq!(
        reset(&mut case, &bad_reset())?.err(),
        Some(Error::OperationActive)
    );
    drop(held);
    Ok(())
}

#[test]
fn a_reset_releases_the_guard_after_an_error_and_after_success() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    assert_eq!(
        reset(&mut case, &bad_reset())?.err(),
        Some(Error::InvalidBinding)
    );
    assert!(case.domain.world.domain.enter_context().is_ok());
    reset(&mut case, &Claim::of_seeded())??;
    assert!(case.domain.world.domain.enter_context().is_ok());
    Ok(())
}

#[test]
fn a_latched_context_gives_a_reset_17_before_the_shape() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let held = case.domain.world.domain.enter_context()?;
    held.latch();
    assert_eq!(
        reset(&mut case, &bad_reset())?.err(),
        Some(Error::ContextClosed)
    );
    drop(held);
    for claim in [bad_reset(), Claim::of_seeded()] {
        assert_eq!(reset(&mut case, &claim)?.err(), Some(Error::ContextClosed));
    }
    Ok(())
}

/// A reset of a ledger the earlier reset emptied is a new reset: it needs
/// the same premises, and it appends one more empty revision.
#[test]
fn a_reset_of_an_empty_ledger_appends_another_revision() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let first = reset(&mut case, &Claim::of_seeded())??;
    let again = Claim::of_seeded().with(|c| {
        c.control = [0x51; 16];
        c.ledger = first.selected_ledger_digest();
        c.reasons = Vec::new();
    });
    let second = reset(&mut case, &again)??;
    assert_ne!(
        second.selected_ledger_digest(),
        first.selected_ledger_digest()
    );
    assert_eq!(ledger(&case)?.ordinal, 5);
    assert!(ledger(&case)?.reasons.is_empty());
    assert_eq!(active_pairs(&case), 2);
    Ok(())
}

/// I214: a reset re-arms only the shares a pre-execution `SetReason` spent
/// (R15.3(6)). The seeded ledger holds both kinds of pair: the trap, as a
/// failure Abort activates it (no share spent), and the revocation, as a
/// pre-execution `SetReason` does (share spent). Exactly the revocation's
/// pair comes back; a ledger of Abort-activated pairs alone re-arms none.
#[test]
fn a_reset_re_arms_only_the_spent_shares() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    assert_eq!(active_pairs(&case), 3);
    reset(&mut case, &Claim::of_seeded())??;
    assert_eq!(active_pairs(&case), 2);
    let mut unspent = seeded(Revocation::None)?;
    let key = member_key(&unspent)?;
    for state in unspent
        .domain
        .world
        .domain
        .quarantine_index
        .get_mut(&key)
        .ok_or("no ledger")?
        .states
        .values_mut()
    {
        state.share_spent = false;
    }
    reset(&mut unspent, &Claim::of_seeded())??;
    assert_eq!(active_pairs(&unspent), 3);
    Ok(())
}

/// An identical retry returns the original receipt and changes nothing;
/// every other bound field conflicts.
#[test]
fn a_retry_returns_the_original_or_conflicts() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let receipt = reset(&mut case, &Claim::of_seeded())??;
    let head = ledger(&case)?.head;
    assert_eq!(reset(&mut case, &Claim::of_seeded())??, receipt);
    assert_eq!(ledger(&case)?.head, head);
    assert_eq!(active_pairs(&case), 2);
    for changed in [
        Claim::of_seeded().with(|c| c.ledger = hash(0x70)),
        Claim::of_seeded().with(|c| {
            c.reasons.pop();
        }),
        Claim::of_seeded().with(|c| c.generation = [0x21; 16]),
        Claim::of_seeded().with(|c| c.head = Some(hash(0x72))),
    ] {
        assert_eq!(reset(&mut case, &changed)?.err(), Some(Error::Conflict));
    }
    assert_eq!(ledger(&case)?.head, head);
    Ok(())
}

/// I239: a retry is answered before the trust evaluation, so it returns the
/// original receipt although its evidence no longer verifies. Another
/// principal (the retained leaf's grantee is not the decision's) gives 4,
/// and a caller without the grant gets 12.
#[test]
fn a_retry_is_answered_from_the_retained_reset_and_its_principal() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let receipt = reset(&mut case, &Claim::of_seeded())??;
    let blind = Setup::standard().with(|s| s.histories = false);
    assert_eq!(
        reset_with(&mut case, &Claim::of_seeded(), &blind)??,
        receipt
    );
    let outsider = Setup::standard().with(|s| s.leaf = hash(0x7f));
    assert_eq!(
        reset_with(&mut case, &Claim::of_seeded(), &outsider)?.err(),
        Some(Error::EvidenceUnavailable)
    );
    let retained = case
        .domain
        .world
        .domain
        .quarantine_controls
        .get_mut(&(target(), CONTROL))
        .ok_or("no retained reset")?;
    let RetainedControlV1::Reset(held) = &mut retained.kind else {
        return Err("not a reset".into());
    };
    held.leaf_grant_id = METADATA_LEAF;
    assert_eq!(
        reset(&mut case, &Claim::of_seeded())?.err(),
        Some(Error::Conflict)
    );
    Ok(())
}

/// R9.7, I245: a control identity that is a committed materialization's
/// `M_id` of T gives 4 before any premise, and nothing changes.
#[test]
fn a_materialization_identity_conflicts() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    case.domain
        .world
        .domain
        .materialization_ids
        .insert((target(), CONTROL));
    assert_eq!(
        reset(&mut case, &Claim::of_seeded())?.err(),
        Some(Error::Conflict)
    );
    assert_eq!(ledger(&case)?.head, HEAD);
    assert!(case.domain.world.domain.quarantine_controls.is_empty());
    Ok(())
}

/// The premises, each refused with its code and nothing changed: another
/// ledger digest or reason set (4), a reason set that is not valid (3: more
/// than four, codes not strictly ascending, a zero evidence digest),
/// another generation (5) and head (6), no index row (12).
#[test]
fn a_premise_that_does_not_hold_refuses_the_reset() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let refused: [(Claim, Error); 9] = [
        (
            Claim::of_seeded().with(|c| c.ledger = hash(0x70)),
            Error::Conflict,
        ),
        (
            Claim::of_seeded().with(|c| {
                c.reasons.pop();
            }),
            Error::Conflict,
        ),
        (
            Claim::of_seeded().with(|c| c.reasons[1].failure_evidence_digest = hash(0x71)),
            Error::Conflict,
        ),
        (
            Claim::of_seeded().with(|c| c.reasons[0].reason = Reason::Unavailable),
            Error::InvalidBinding,
        ),
        (
            Claim::of_seeded().with(|c| c.reasons.push(c.reasons[1])),
            Error::InvalidBinding,
        ),
        (
            Claim::of_seeded().with(|c| {
                c.reasons = vec![
                    c.reasons[0],
                    c.reasons[1],
                    Evidence {
                        reason: Reason::Unavailable,
                        failure_evidence_digest: hash(0x96),
                    },
                    Evidence {
                        reason: Reason::Unavailable,
                        failure_evidence_digest: hash(0x97),
                    },
                    Evidence {
                        reason: Reason::Unavailable,
                        failure_evidence_digest: hash(0x98),
                    },
                ];
            }),
            Error::InvalidBinding,
        ),
        (
            Claim::of_seeded().with(|c| c.reasons[0].failure_evidence_digest = hash(0)),
            Error::InvalidBinding,
        ),
        (
            Claim::of_seeded().with(|c| c.generation = [0x21; 16]),
            Error::StaleGeneration,
        ),
        (
            Claim::of_seeded().with(|c| c.head = Some(hash(0x72))),
            Error::StaleFrontier,
        ),
    ];
    for (claim, error) in refused {
        assert_eq!(reset(&mut case, &claim)?.err(), Some(error));
        assert_eq!(ledger(&case)?.head, HEAD);
        assert_eq!(active_pairs(&case), 3);
        assert!(case.domain.world.domain.quarantine_controls.is_empty());
    }
    case.domain.world.domain.quarantine_index.clear();
    assert_eq!(
        reset(&mut case, &Claim::of_seeded())?.err(),
        Some(Error::EvidenceUnavailable)
    );
    Ok(())
}

/// I237: a caller without the reset grant gets 12 whatever the premise:
/// an existing control identity, an absent one, a CQK1 with no index row
/// and a T with an unresolved pass. It learns nothing about the state.
#[test]
fn a_caller_without_the_grant_gets_12_for_every_premise() -> TestResult {
    let outsider = Setup::standard().with(|s| s.leaf = hash(0x7f));
    let mut case = seeded(Revocation::None)?;
    reset(&mut case, &Claim::of_seeded())??;
    let existing = Claim::of_seeded();
    let absent = Claim::of_seeded().with(|c| c.control = [0x51; 16]);
    for claim in [&existing, &absent] {
        assert_eq!(
            reset_with(&mut case, claim, &outsider)?.err(),
            Some(Error::EvidenceUnavailable)
        );
    }
    case.domain.world.domain.quarantine_index.clear();
    assert_eq!(
        reset_with(&mut case, &absent, &outsider)?.err(),
        Some(Error::EvidenceUnavailable)
    );
    let mut busy = seeded(Revocation::None)?;
    let pass = unresolved_pass(busy.head)?;
    busy.domain
        .world
        .domain
        .pass_records
        .insert((target(), [9; 16]), pass);
    assert_eq!(
        reset_with(&mut busy, &Claim::of_seeded(), &outsider)?.err(),
        Some(Error::EvidenceUnavailable)
    );
    Ok(())
}

/// A zero control identity is a shape refusal (3) before any authority; a
/// credential that does not verify, or expired at the sample, gives 12.
#[test]
fn the_shape_precedes_the_authority_and_a_bad_credential_gives_12() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let zero = Claim::of_seeded().with(|c| c.control = [0; 16]);
    assert_eq!(reset(&mut case, &zero)?.err(), Some(Error::InvalidBinding));
    let expired = Setup::standard().with(|s| s.expires = 400);
    assert_eq!(
        reset_with(&mut case, &Claim::of_seeded(), &expired)?.err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(ledger(&case)?.head, HEAD);
    Ok(())
}

/// I238: the host derives the refs from the administrative decision, the
/// deadline `B` as the earlier of the decision bound, the FAE1 expiry and the
/// metadata owner's expiry, and the TPS1 digest the registry retains.
#[test]
fn the_host_derives_the_refs_the_deadline_and_the_trust_snapshot() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let request = CommunityAdministrativeRequestV1::derive(
        &CommunityAdministrativeOperationV1::QuarantineReset {
            timeline: target(),
            control_operation_id: CONTROL,
        },
    )?;
    let (_, admission) = case.domain.world.call_and_admit(request, DATA_LEAF)?;
    let ready = staged(&mut case, &Setup::standard())?;
    assert_eq!(ready.authority.leaf_grant_id, DATA_LEAF);
    assert_eq!(ready.authority.principal_ref, admission.principal_ref());
    assert_eq!(
        ready.authority.authorization_ref,
        admission.authorization_ref()
    );
    assert_eq!(ready.authority.bound_micros, EXPIRES);
    assert_eq!(
        ready.premises.trust_snapshot_digest,
        Hash::from_bytes(case.material.tps1_digest())
    );
    let short = Setup::standard().with(|s| s.expires = 10_000_000);
    assert_eq!(
        staged(&mut case, &short)?.authority.bound_micros,
        10_000_000
    );
    Ok(())
}

/// Evidence the registry cannot verify at the host's coordinates gives 12,
/// and the quarantine stays.
#[test]
fn histories_that_do_not_verify_refuse_the_reset() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let blind = Setup::standard().with(|s| s.histories = false);
    assert_eq!(
        reset_with(&mut case, &Claim::of_seeded(), &blind)?.err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(ledger(&case)?.head, HEAD);
    Ok(())
}

/// I241: the writer refuses (12) when the inventory generation or the CSI1
/// the operation read moved, and writes nothing.
#[test]
fn a_moved_inventory_generation_or_selection_refuses_the_writer() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let before = untouched(&case)?;
    let result = reset_between(&mut case, |domain, _| domain.inventory_generation += 1)?;
    assert_eq!(result.err(), Some(Error::EvidenceUnavailable));
    assert_eq!(untouched(&case)?.0, before.0);
    let result = reset_between(&mut case, |domain, _| {
        if let Some((_, sealed)) = domain.selection.as_mut() {
            sealed.address = hash(0x99);
        } else if let Some(record) = domain.bootstrap.as_mut() {
            record.selection.address = hash(0x99);
        }
    })?;
    assert_eq!(result.err(), Some(Error::EvidenceUnavailable));
    assert_eq!(untouched(&case)?.0, before.0);
    assert!(case.domain.world.domain.quarantine_controls.is_empty());
    Ok(())
}

/// The writer refuses (12) at and after the deadline `B`, which is the FAE1
/// expiry here, and the quarantine stays; one microsecond before it commits.
/// Every case reads all five scripted marks (the reservation's two, the
/// guard's two and the writer's elapsed mark), so the offset on the fifth is
/// the writer's elapsed time.
#[test]
fn the_writer_refuses_at_and_after_the_deadline() -> TestResult {
    let bound = EXPIRES - NOW;
    for (offset, refused) in [(bound - 1, false), (bound, true), (bound + 1_000, true)] {
        let mut case = seeded(Revocation::None)?;
        let zero = Duration::ZERO;
        let marks = |case: &QuarantineCase| {
            case.domain
                .mono
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .samples_taken()
        };
        let setup = marks(&case);
        case.domain
            .script_mono(&[zero, zero, zero, zero, Duration::from_micros(offset)]);
        let result = reset(&mut case, &Claim::of_seeded())?;
        assert_eq!(marks(&case) - setup, 5);
        if refused {
            assert_eq!(result.err(), Some(Error::EvidenceUnavailable));
            assert_eq!(ledger(&case)?.head, HEAD);
            assert!(case.domain.world.domain.quarantine_controls.is_empty());
        } else {
            result?;
            assert_ne!(ledger(&case)?.head, HEAD);
        }
    }
    Ok(())
}

/// I238: the metadata owner's expiry lowers `B` when it is the earliest.
#[test]
fn the_metadata_owners_expiry_lowers_the_deadline() -> TestResult {
    let mut case = seeded_expiring(Revocation::None, 20_000_000)?;
    assert_eq!(
        staged(&mut case, &Setup::standard())?
            .authority
            .bound_micros,
        20_000_000
    );
    Ok(())
}

/// A denied metadata `write` decision gives 12 before the retry lookup,
/// even for a retry the original receipt would answer.
#[test]
fn a_denied_metadata_write_refuses_every_reset() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    reset(&mut case, &Claim::of_seeded())??;
    let denied = Setup::standard().with(|s| s.metadata_leaf = Some(hash(0x7e)));
    for claim in [
        Claim::of_seeded(),
        Claim::of_seeded().with(|c| c.control = [0x51; 16]),
    ] {
        assert_eq!(
            reset_with(&mut case, &claim, &denied)?.err(),
            Some(Error::EvidenceUnavailable)
        );
    }
    Ok(())
}

/// I241b: any of the evaluated decisions or the TPS1 digest that differs at
/// the writer gives 12 and writes nothing.
#[test]
fn a_decision_that_differs_at_the_writer_refuses_it() -> TestResult {
    type Tamper = fn(&mut StagedResetV1);
    // The leaf grant is also the locator of the second evaluation, so another
    // leaf is refused by that evaluation itself before the comparison.
    let tampers: [Tamper; 4] = [
        |staged| staged.authority.leaf_grant_id = METADATA_LEAF,
        |staged| staged.authority.authorization_ref.digest[0] ^= 1,
        |staged| staged.authority.metadata.key.2.push(hash(1)),
        |staged| staged.premises.trust_snapshot_digest = hash(0x55),
    ];
    for tamper in tampers {
        let mut case = seeded(Revocation::None)?;
        let before = untouched(&case)?;
        let result = reset_between(&mut case, |_, staged| tamper(staged))?;
        assert_eq!(result.err(), Some(Error::EvidenceUnavailable));
        assert_eq!(untouched(&case)?, before);
    }
    Ok(())
}

/// A writer past the deadline with a changed decision refuses too, and writes
/// nothing. Both refusals are 12, so which one is judged first cannot be
/// observed; the bound check consumes the call and is judged first.
#[test]
fn a_late_writer_with_a_changed_decision_refuses() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let zero = Duration::ZERO;
    let late = Duration::from_micros(EXPIRES - NOW);
    case.domain.script_mono(&[zero, zero, zero, zero, late]);
    let before = untouched(&case)?;
    let result = reset_between(&mut case, |_, staged| {
        staged.premises.trust_snapshot_digest = hash(0x55);
    })?;
    assert_eq!(result.err(), Some(Error::EvidenceUnavailable));
    assert_eq!(untouched(&case)?, before);
    Ok(())
}

/// I241b: a TPS1 the registry adopts between the evaluation and the writer
/// gives 12 and writes nothing.
#[test]
fn a_changed_trust_snapshot_refuses_the_writer() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let newer = case.domain.harness.env.material(
        &Spec {
            revocation_tick: 0,
            ..spec(2, 2).at(0, 0)
        },
        &tps_after(&case.material),
    )?;
    assert_ne!(newer.tps1_digest(), case.material.tps1_digest());
    let anchor = case.domain.harness.env.anchor.clone();
    let trusted = newer.trusted()?;
    let before = untouched(&case)?;
    let result = reset_between(&mut case, |domain, _| {
        let advanced = PluginTrustPolicyRegistryV1::advance_policy(
            &mut domain.store,
            &anchor,
            &newer.tps1,
            &newer.evidence,
            trusted,
            newer.tick,
        );
        assert!(advanced.is_ok());
    })?;
    assert_eq!(result.err(), Some(Error::EvidenceUnavailable));
    assert_eq!(untouched(&case)?, before);
    Ok(())
}

/// A reset needs no unresolved pass of T (7).
#[test]
fn an_unresolved_pass_refuses_the_reset() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let pass = unresolved_pass(case.head)?;
    case.domain
        .world
        .domain
        .pass_records
        .insert((target(), [9; 16]), pass);
    assert_eq!(
        reset(&mut case, &Claim::of_seeded())?.err(),
        Some(Error::PassUnresolved)
    );
    assert_eq!(ledger(&case)?.head, HEAD);
    Ok(())
}

/// A reset cannot override Revoked while the trust source still denies the
/// release (12), and the quarantine stays.
#[test]
fn a_reset_cannot_override_a_revoked_release() -> TestResult {
    let mut case = seeded(Revocation::Artifact)?;
    assert_eq!(
        reset(&mut case, &Claim::of_seeded())?.err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(ledger(&case)?.head, HEAD);
    assert_eq!(active_pairs(&case), 3);
    Ok(())
}

/// A pass of T that no terminal record resolved.
fn unresolved_pass(head: Hash) -> Fallible<CommunityPassRecordV1> {
    Ok(CommunityPassRecordV1 {
        reserved: CommunityReservedPassV1 {
            reservation: CommunityReservationInputV1 {
                pass_key: CommunityPassKeyV1::new(target(), GENERATION, 7)?,
                request_digest: hash(80),
                native_producer_ordinal: 5,
                predecessor_head_digest: head,
                roster_digest: hash(81),
                prepared_input_set_digest: hash(82),
                profile_digest: hash(83),
                evidence_not_after_micros: HORIZON,
            },
            cbq1_digest: hash(84),
            csb1_digest: hash(0x84),
            cpv1_digest: hash(0x85),
            quote_maxima: [1, 2, 3],
            trace_rows: 2,
            members: Vec::new(),
            metadata_key: [0x61; 16],
            failure_cohort_key: [0x62; 16],
            trace_cohorts: None,
            key_demand: 0,
            generation_horizon_micros: HORIZON,
            outcome_horizon_micros: HORIZON,
        },
        prior_shared_counts: CommunitySharedCountsV1 {
            nodes: 0,
            edges: 0,
            declared_inputs: 0,
            encoded_record_bytes: 0,
        },
        materialization: None,
        status: CommunityPassStatusV1::Reserved,
        sealed_result_digest: None,
        live: false,
    })
}

/// What a refused reset leaves alone: the ledger head and ordinal, the
/// active pairs, the retained controls, the inventory generation and the
/// pending ledger.
fn untouched(case: &QuarantineCase) -> Fallible<(Hash, u64, u64, usize, u64, usize)> {
    let domain = &case.domain.world.domain;
    Ok((
        ledger(case)?.head,
        ledger(case)?.ordinal,
        active_pairs(case),
        domain.quarantine_controls.len(),
        domain.inventory_generation,
        domain.pending_reservations.len(),
    ))
}

/// The seeded domain with the first member's context of three members, so
/// `F_q` is 30 targets less the three active pairs' 6.
fn contextual() -> Fallible<QuarantineCase> {
    let mut case = seeded(Revocation::None)?;
    assert_eq!(active_pairs(&case), 3);
    case.domain
        .world
        .domain
        .erasure_contexts
        .entry(target())
        .or_default()
        .members = 3;
    Ok(case)
}

/// The reset applied: two active pairs stay and no reason is left.
fn assert_applied(
    case: &QuarantineCase,
    result: Result<CommunityQuarantineReceiptV1, Error>,
) -> TestResult {
    result?;
    assert_eq!(active_pairs(case), 2);
    let ledger = ledger(case)?;
    assert!(ledger.reasons.is_empty());
    Ok(())
}

/// The reset refused with 14 and left what `before` held.
fn assert_refused(
    case: &QuarantineCase,
    result: Result<CommunityQuarantineReceiptV1, Error>,
    before: (Hash, u64, u64, usize, u64, usize),
) -> TestResult {
    assert_eq!(result.err(), Some(Error::CapacityExhausted));
    let now = untouched(case)?;
    assert_eq!(now, before);
    let ledger = ledger(case)?;
    assert_eq!(ledger.reasons.len(), 2);
    Ok(())
}

/// The reset of the seeded claim: applied, or the refusal and what it left.
fn reset_or_refused(mut case: QuarantineCase, applied: bool) -> TestResult {
    let before = untouched(&case)?;
    let result = reset(&mut case, &Claim::of_seeded())?;
    if applied {
        assert_applied(&case, result)
    } else {
        assert_refused(&case, result, before)
    }
}

/// R13.1(3), I136: a reset re-arms the spent `F_q` share (two targets and a
/// row), which must fit the actor's budget like any reserve. With T's actor
/// exactly at the community line after the re-arm the reset applies; one
/// target more pending gives 14, keeps the quarantine and changes nothing.
#[test]
fn a_reset_that_cannot_re_arm_its_reserve_gives_14() -> TestResult {
    for (extra, applied) in [(0, true), (1, false)] {
        let mut case = contextual()?;
        let domain = &mut case.domain.world.domain;
        let base = domain
            .erasure_budget(target())?
            .actors
            .iter()
            .map(|actor| actor.targets)
            .max()
            .ok_or("an actor")?;
        let free = COMMUNITY_ERASURE_TARGET_LINE_V1 - base - (30 - 6) - 2;
        domain
            .store
            .bind_erasure_rows_for_test(target(), community_rows(1_000, free / 2)?);
        // Pending targets take the rest of the line, and `extra` one more.
        domain.pending_reservations.insert(
            (target(), [9; 16]),
            CommunityPendingReservationV1 {
                targets: free % 2 + extra,
                rows: 0,
            },
        );
        reset_or_refused(case, applied)?;
    }
    Ok(())
}

/// The same on the rows side: consented rows cost no targets, so only T's
/// 4,096-row bound can refuse. The re-arm adds one row to T's `F_q` rows
/// (twelve held, thirteen after), so T's committed rows of 4,083 reset and
/// 4,084 give 14.
#[test]
fn a_reset_that_cannot_re_arm_its_rows_gives_14() -> TestResult {
    for (committed, applied) in [(4_083_u64, true), (4_084, false)] {
        let mut case = contextual()?;
        let domain = &mut case.domain.world.domain;
        let held = domain
            .erasure_budget(target())?
            .rows
            .get(&target())
            .copied()
            .ok_or("rows of T")?;
        let consented = (0..committed - held)
            .map(|seed| erasure_row("budget", ArtifactDataClassV1::ConsentedSharedData, 0, seed))
            .collect::<Fallible<Vec<_>>>()?;
        domain.store.bind_erasure_rows_for_test(target(), consented);
        reset_or_refused(case, applied)?;
    }
    Ok(())
}

/// R13.1(3): the reserve a reset re-arms is two targets per spent share. With
/// both reasons' shares spent it is four targets: exactly at the line the
/// reset applies, one target more pending gives 14 and changes nothing.
#[test]
fn a_reset_re_arms_two_targets_per_spent_share() -> TestResult {
    for (extra, applied) in [(0, true), (1, false)] {
        let mut case = contextual()?;
        let key = member_key(&case)?;
        let domain = &mut case.domain.world.domain;
        for state in domain
            .quarantine_index
            .get_mut(&key)
            .ok_or("no ledger")?
            .states
            .values_mut()
        {
            state.share_spent = true;
        }
        let base = domain
            .erasure_budget(target())?
            .actors
            .iter()
            .map(|actor| actor.targets)
            .max()
            .ok_or("an actor")?;
        let free = COMMUNITY_ERASURE_TARGET_LINE_V1 - base - (30 - 6) - 4;
        domain
            .store
            .bind_erasure_rows_for_test(target(), community_rows(1_000, free / 2)?);
        domain.pending_reservations.insert(
            (target(), [9; 16]),
            CommunityPendingReservationV1 {
                targets: free % 2 + extra,
                rows: 0,
            },
        );
        let before = untouched(&case)?;
        let result = reset(&mut case, &Claim::of_seeded())?;
        if applied {
            result?;
            assert_eq!(active_pairs(&case), 1);
        } else {
            assert_eq!(result.err(), Some(Error::CapacityExhausted));
            assert_eq!(untouched(&case)?, before);
        }
    }
    Ok(())
}

/// R13.1(3): a reset that re-arms no share holds nothing more, so even an
/// actor already past the line is never refused for the budget.
#[test]
fn a_reset_that_re_arms_nothing_is_never_refused_for_the_budget() -> TestResult {
    let mut case = contextual()?;
    let key = member_key(&case)?;
    let domain = &mut case.domain.world.domain;
    for state in domain
        .quarantine_index
        .get_mut(&key)
        .ok_or("no ledger")?
        .states
        .values_mut()
    {
        state.share_spent = false;
    }
    domain.pending_reservations.insert(
        (target(), [9; 16]),
        CommunityPendingReservationV1 {
            targets: COMMUNITY_ERASURE_TARGET_LINE_V1 + 1,
            rows: 0,
        },
    );
    reset(&mut case, &Claim::of_seeded())??;
    assert_eq!(active_pairs(&case), 3);
    Ok(())
}

/// The trust evaluation of the reset's call at `sample_micros`.
fn trust_at(case: &mut QuarantineCase, sample_micros: u64) -> Fallible<Result<Hash, Error>> {
    with_call(
        case,
        &Claim::of_seeded(),
        &Setup::standard(),
        |domain, _, lifecycle, _, call| {
            domain.evaluate_reset_trust(lifecycle.trust_scope(), call, sample_micros)
        },
    )
}

/// The premises of the reset with the reservation sample `sample_micros`.
fn premises_at(case: &mut QuarantineCase, sample_micros: u64) -> Fallible<Result<(), Error>> {
    let mut authority = staged(case, &Setup::standard())?.authority;
    authority.sample_micros = sample_micros;
    with_call(
        case,
        &Claim::of_seeded(),
        &Setup::standard(),
        |domain, context, lifecycle, _, call| {
            let cqk1 = CommunityQuarantineKeyV1::new(
                call.timeline,
                call.stable_entry,
                call.implementation,
            )?;
            domain
                .reset_premises(lifecycle, context, call, (cqk1, &authority))
                .map(drop)
        },
    )
}

/// I238: the member's trust is evaluated at the UTC second of the call's own
/// reservation sample `t_r`, never at another time. The fixture's PTR1 root
/// expires at UTC second 100: a sample in second 99 is admitted and one in
/// second 101 gives 12, through the premises as through the evaluation, and
/// the sample the premises receive is the call's own.
#[test]
fn the_trust_is_evaluated_at_the_second_of_the_reservation_sample() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    assert_eq!(
        staged(&mut case, &Setup::standard())?
            .authority
            .sample_micros,
        NOW
    );
    assert!(trust_at(&mut case, 99_999_999)?.is_ok());
    assert_eq!(
        trust_at(&mut case, 101_000_000)?.err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(premises_at(&mut case, NOW)?, Ok(()));
    assert_eq!(
        premises_at(&mut case, 101_000_000)?,
        Err(Error::EvidenceUnavailable)
    );
    Ok(())
}

/// [`seeded`] with T's committed host Tick set to `tick`.
fn seeded_at_tick(revocation: Revocation, tick: u64) -> Fallible<QuarantineCase> {
    let mut case = seeded(revocation)?;
    case.domain
        .world
        .domain
        .pass_states
        .get_mut(&target())
        .ok_or("the initialized pass state")?
        .committed_tick = tick;
    Ok(case)
}

/// The reset evaluates the member's trust at T's committed host Tick: a
/// revocation in force from Tick 5 does not block a reset at Tick 0 and
/// blocks one at Tick 5, leaving the ledger as it was.
#[test]
fn a_reset_evaluates_trust_at_the_committed_host_tick() -> TestResult {
    let mut baseline = seeded_at_tick(Revocation::ArtifactFromTick5, 0)?;
    reset(&mut baseline, &Claim::of_seeded())??;
    assert_ne!(ledger(&baseline)?.head, HEAD);

    let mut case = seeded_at_tick(Revocation::ArtifactFromTick5, 5)?;
    assert_eq!(
        reset(&mut case, &Claim::of_seeded())?.err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(ledger(&case)?.head, HEAD);
    Ok(())
}

/// A nonzero committed host Tick alone does not fail the reset: with no
/// revocation the member's trust still holds at Tick 5.
#[test]
fn a_nonzero_committed_host_tick_keeps_an_unrevoked_member_trusted() -> TestResult {
    let mut case = seeded_at_tick(Revocation::None, 5)?;
    reset(&mut case, &Claim::of_seeded())??;
    assert_ne!(ledger(&case)?.head, HEAD);
    Ok(())
}

/// A stable entry the key refuses gives an error before any decision, and
/// the quarantine stays.
#[test]
fn a_malformed_stable_entry_refuses_the_reset() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let before = untouched(&case)?;
    let setup = Setup::standard().with(|s| s.entry = "not an entry!");
    assert_eq!(
        reset_with(&mut case, &Claim::of_seeded(), &setup)?.err(),
        Some(Error::InvalidBinding)
    );
    assert_eq!(untouched(&case)?, before);
    Ok(())
}

/// A metadata owner with one wall sample cannot serve both the prepare
/// phase's decision and the writer's second evaluation: the reset gives 12
/// and writes nothing.
#[test]
fn a_metadata_owner_out_of_samples_refuses_the_writer() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    case.domain.metadata = metadata_authority(&SEAL, metadata_registry(&SEAL)?, 1)?;
    let before = untouched(&case)?;
    assert_eq!(
        reset(&mut case, &Claim::of_seeded())?.err(),
        Some(Error::EvidenceUnavailable)
    );
    assert_eq!(untouched(&case)?, before);
    Ok(())
}

/// The CSI1 compare reads the sealed selection, or the bootstrap record's
/// while none is sealed, and refuses a moved generation or address.
#[test]
fn the_selection_compare_falls_back_to_the_bootstrap_record() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let domain = &mut case.domain.world.domain;
    domain.selection = None;
    let generation = domain.inventory_generation;
    let address = domain
        .bootstrap
        .as_ref()
        .ok_or("a bootstrap record")?
        .selection
        .address;
    assert_eq!(domain.selection_unmoved(generation, address), Ok(()));
    assert_eq!(
        domain.selection_unmoved(generation, hash(0x99)),
        Err(Error::EvidenceUnavailable)
    );
    domain.bootstrap = None;
    assert_eq!(
        domain.selection_unmoved(generation, address),
        Err(Error::EvidenceUnavailable)
    );
    Ok(())
}

/// R16.7 step 7: the writer reads the registry's retained TPS1 again; a
/// registry that no longer answers gives 12 and writes nothing.
#[test]
fn a_registry_that_stops_answering_refuses_the_writer() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let before = untouched(&case)?;
    let result = reset_between(&mut case, |domain, _| {
        domain.store.forget_plugin_trust_scopes_for_test();
    })?;
    assert_eq!(result.err(), Some(Error::EvidenceUnavailable));
    assert_eq!(untouched(&case)?, before);
    Ok(())
}

/// The retained reset `CONTROL` of `case`.
fn retained_reset(case: &QuarantineCase) -> Fallible<&super::RetainedResetV1> {
    let committed = case
        .domain
        .world
        .domain
        .quarantine_controls
        .get(&(target(), CONTROL))
        .ok_or("no retained reset")?;
    match &committed.kind {
        RetainedControlV1::Reset(held) => Ok(held),
        RetainedControlV1::SetReason(_) => Err("not a reset".into()),
    }
}

/// The metadata key that sealed the retained reset.
fn reset_key(case: &QuarantineCase) -> Fallible<&VaultKeyV1> {
    let id = retained_reset(case)?.sealed.metadata_key;
    Ok(case
        .domain
        .world
        .domain
        .keys
        .get(&id)
        .ok_or("no metadata key")?)
}

/// The plaintext of each sealed record of the retained reset `CONTROL`.
fn sealed_plaintexts(case: &QuarantineCase) -> Fallible<Vec<Vec<u8>>> {
    let key = reset_key(case)?;
    Ok(retained_reset(case)?
        .sealed
        .records
        .iter()
        .map(|sealed| key.open(sealed).map(|bytes| bytes.to_vec()))
        .collect::<Result<Vec<_>, Error>>()?)
}

/// What the authority steps of a reset found, as its records bind them.
struct Found {
    reservation_id: u64,
    sample_micros: u64,
    authorization_digest: Hash,
    administrative_request: Hash,
    metadata_decision: Hash,
    metadata_request: Hash,
    administrative_row: CommunityAuthorityViewRowV1,
}

fn found_of(domain: &MemoryCommunityDomainV1, staged: &StagedResetV1) -> Result<Found, Error> {
    let authority = &staged.authority;
    let administrative_row = CommunityStoreDomainV1::authority_row(
        domain,
        authority.leaf_grant_id,
        &authority.administrative_request,
    )?;
    Ok(Found {
        reservation_id: authority.reservation_id,
        sample_micros: authority.sample_micros,
        authorization_digest: Hash::from_bytes(authority.authorization_ref.digest),
        administrative_request: authority.administrative_request.binding_digest(),
        metadata_decision: authority.metadata.decision_digest,
        metadata_request: authority.metadata.request.binding_digest(),
        administrative_row,
    })
}

/// A committed reset with what it read and left.
struct Applied {
    case: QuarantineCase,
    receipt: CommunityQuarantineReceiptV1,
    keys_before: usize,
    inventory_before: u64,
    plain: Vec<Vec<u8>>,
    found: Found,
}

/// The seeded claim reset, with the facts its authority steps found.
fn run_applied(case: &mut QuarantineCase) -> Fallible<(CommunityQuarantineReceiptV1, Found)> {
    let mut found = None;
    let receipt = reset_between(case, |domain, staged| {
        found = Some(found_of(domain, staged));
    })??;
    Ok((receipt, found.ok_or("no staged reset")??))
}

fn applied() -> Fallible<Applied> {
    let mut case = seeded(Revocation::None)?;
    let domain = &case.domain.world.domain;
    let (keys_before, inventory_before) = (domain.keys.len(), domain.inventory_generation);
    let (receipt, found) = run_applied(&mut case)?;
    let plain = sealed_plaintexts(&case)?;
    Ok(Applied {
        case,
        receipt,
        keys_before,
        inventory_before,
        plain,
        found,
    })
}

fn view_of(applied: &Applied) -> Fallible<CommunityCurrentViewV1> {
    Ok(CommunityCurrentViewV1::from_canonical_cbor(
        &applied.plain[1],
    )?)
}

fn evidence_of(applied: &Applied) -> Fallible<CommunityAuthorityEvidenceV1> {
    Ok(CommunityAuthorityEvidenceV1::from_canonical_cbor(
        &applied.plain[2],
    )?)
}

/// The CQC1 digest, the CQR1 digest and the request digest the CQR1 names.
fn request_and_revision(applied: &Applied) -> Fallible<(Hash, Hash, Hash)> {
    let implementation = &applied.case.roster.implementation;
    let request =
        CommunityQuarantineControlV1::from_canonical_cbor(&applied.plain[3], implementation)?;
    let revision =
        CommunityQuarantineRevisionV1::from_canonical_cbor(&applied.plain[4], implementation)?;
    Ok((
        request.digest(),
        revision.digest(),
        revision.as_input().control_request_digest,
    ))
}

/// The schema label of each sealed record of the retained reset.
fn schema_magics(case: &QuarantineCase) -> Fallible<Vec<[u8; 4]>> {
    Ok(retained_reset(case)?
        .sealed
        .records
        .iter()
        .map(|sealed| {
            CommunityMetadataEnvelopeV1::from_canonical_cbor(&sealed.envelope)
                .map(|framed| framed.schema().magic())
        })
        .collect::<Result<Vec<_>, Error>>()?)
}

/// A reset commits one fresh metadata key and six sealed records, and
/// advances the inventory generation once.
#[test]
fn a_reset_commits_one_fresh_key_and_six_records() -> TestResult {
    let a = applied()?;
    let domain = &a.case.domain.world.domain;
    assert_eq!(domain.keys.len(), a.keys_before + 1);
    assert_eq!(domain.inventory_generation, a.inventory_before + 1);
    assert_eq!(a.plain.len(), 6);
    assert_eq!(a.plain[5].as_slice(), a.receipt.outcome());
    let (request, revision, linked) = request_and_revision(&a)?;
    assert_eq!(request, a.receipt.request_digest());
    assert_eq!(revision, a.receipt.selected_ledger_digest());
    assert_eq!(linked, request);
    Ok(())
}

/// The records are sealed in order under their schemas, covered by the
/// metadata anchor and the key's protection identity.
#[test]
fn the_records_are_sealed_under_their_schemas_and_cover() -> TestResult {
    let a = applied()?;
    let expected = [
        CommunityMetadataSchemaV1::Cci1,
        CommunityMetadataSchemaV1::Cav1,
        CommunityMetadataSchemaV1::Cau1,
        CommunityMetadataSchemaV1::Cqc1,
        CommunityMetadataSchemaV1::Cqr1,
        CommunityMetadataSchemaV1::Cqo1,
    ];
    assert_eq!(
        schema_magics(&a.case)?,
        expected.map(CommunityMetadataSchemaV1::magic)
    );
    let held = retained_reset(&a.case)?;
    let framed =
        CommunityMetadataEnvelopeV1::from_canonical_cbor(&held.sealed.records[0].envelope)?;
    let cover = framed.scope_cover().as_input();
    assert_eq!(cover.metadata_anchor_timeline, target());
    assert_eq!(cover.metadata_anchor_generation, GENERATION);
    assert_eq!(cover.protection_operation_id, held.sealed.metadata_key);
    assert_eq!(cover.metadata_not_after_micros, HORIZON);
    Ok(())
}

/// The CCI1 is the metadata key's one key-vault copy: owned, due at the
/// metadata horizon and holding the key's intent digest.
#[test]
fn the_reset_key_has_one_owned_key_vault_copy() -> TestResult {
    let a = applied()?;
    let copy = CommunityCopyInventoryV1::from_canonical_cbor(&a.plain[0])?;
    let fields = copy.as_input();
    assert_eq!(fields.holder, CommunityCopyHolderV1::KeyVault);
    assert_eq!(fields.state, CommunityCopyStateV1::Owned);
    assert_eq!(fields.deadline_micros, HORIZON);
    assert_eq!(fields.holder_digest, reset_key(&a.case)?.intent().digest());
    assert!(fields.parent_operation == CommunityArtifactOperationV1::Control(CONTROL));
    assert!(a.plain[1..]
        .iter()
        .all(|other| CommunityCopyInventoryV1::from_canonical_cbor(other).is_err()));
    Ok(())
}

/// The CAV1 states T's selection at the inventory generation read before the
/// commit, with no scope row.
#[test]
fn the_reset_view_states_the_selection() -> TestResult {
    let a = applied()?;
    let view = view_of(&a)?;
    let fields = view.as_input();
    assert_eq!(fields.inventory_generation, a.inventory_before);
    assert_eq!(fields.generation, GENERATION);
    assert!(fields.scope_rows.is_empty());
    let domain = &a.case.domain.world.domain;
    let selected = domain.agreed_view(target()).ok_or("no selected view")?;
    assert!(fields.selected_head == Some(selected.head_ref));
    assert_eq!(fields.timeline, target());
    assert_eq!(fields.store_incarnation, domain.store_incarnation);
    Ok(())
}

/// A distinct administrative chain joins the metadata chain's row, ascending.
#[test]
fn a_distinct_administrative_chain_joins_the_metadata_row() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    let ready = staged(&mut case, &Setup::standard())?;
    let metadata = (
        ready.authority.metadata.leaf_grant_id,
        &ready.authority.metadata.request,
    );
    let domain = &case.domain.world.domain;
    let alone = domain.head_view(target(), vec![], metadata)?;
    let chain = alone.authority_rows[0];
    let later = CommunityAuthorityViewRowV1 {
        head_seq: chain.head_seq + 1,
        ..chain
    };
    let joined = domain.joined_head(target(), later, metadata)?;
    assert_eq!(joined.authority_rows.len(), 2);
    assert!(joined.authority_rows[0] == chain);
    assert_eq!(joined.authority_rows[1].head_seq, chain.head_seq + 1);
    Ok(())
}

/// The CAV1 holds the member's trust row only.
#[test]
fn the_reset_view_holds_the_members_trust_row_only() -> TestResult {
    let a = applied()?;
    let view = view_of(&a)?;
    let rows = &view.as_input().trust_rows;
    let trust = rows.first().ok_or("a trust row")?;
    assert_eq!(rows.len(), 1);
    assert_eq!(trust.plugin_id, a.case.roster.implementation.plugin_id());
    assert_eq!(
        trust.policy_digest,
        Hash::from_bytes(a.case.material.tps1_digest())
    );
    assert_eq!(trust.active_manifest_digest, a.case.roster.pmf1);
    assert_eq!(
        trust.active_release_digest,
        Hash::from_bytes(*a.case.roster.implementation.release_digest().as_bytes())
    );
    Ok(())
}

/// The CAV1 holds the metadata key's row.
#[test]
fn the_reset_view_holds_the_metadata_keys_row() -> TestResult {
    let a = applied()?;
    let view = view_of(&a)?;
    let rows = &view.as_input().key_rows;
    let row = rows.first().ok_or("a key row")?;
    let intent = reset_key(&a.case)?.intent();
    assert_eq!(rows.len(), 1);
    assert_eq!(row.key_intent_digest, intent.digest());
    assert_eq!(
        row.material_fingerprint,
        intent.as_input().material_fingerprint
    );
    Ok(())
}

/// The CAV1 holds an authority row for the chain of each decision the CAU1
/// names, and no other.
#[test]
fn the_reset_view_holds_the_decisions_authority_rows() -> TestResult {
    let a = applied()?;
    let view = view_of(&a)?;
    let rows = &view.as_input().authority_rows;
    let evidence = evidence_of(&a)?;
    let decisions = &evidence.as_input().decision_rows;
    assert!(decisions.iter().all(|decision| rows.iter().any(|row| {
        row.authority_timeline == decision.authority_timeline
            && row.head_seq == decision.head_seq
            && row.revocation_epoch == decision.revocation_epoch
    })));
    let distinct: std::collections::BTreeSet<_> = decisions
        .iter()
        .map(|decision| {
            (
                decision.authority_timeline.inner().to_bytes(),
                decision.head_seq,
                decision.revocation_epoch,
            )
        })
        .collect();
    assert_eq!(rows.len(), distinct.len());
    assert!(rows.contains(&a.found.administrative_row));
    Ok(())
}

/// The CAU1 is the reset's control evidence: no object row, the member
/// recipient and the premise the CAV1 states.
#[test]
fn the_reset_evidence_binds_the_request_and_the_view() -> TestResult {
    let a = applied()?;
    let evidence = evidence_of(&a)?;
    let fields = evidence.as_input();
    assert!(fields.operation == CommunityArtifactOperationV1::Control(CONTROL));
    assert_eq!(fields.input_identity, a.receipt.request_digest());
    assert!(fields.object_bindings.is_empty());
    assert_eq!(fields.timeline, target());
    assert_eq!(fields.generation, GENERATION);
    assert_eq!(
        fields.store_incarnation,
        a.case.domain.world.domain.store_incarnation
    );
    assert_eq!(fields.inventory_generation, a.inventory_before);
    assert_eq!(fields.current_premise_digest, view_of(&a)?.digest());
    assert_eq!(fields.evidence_not_after_micros, HORIZON);
    assert_eq!(
        fields.recipient_identity_digest,
        community_recipient_identity_digest_v1(RECIPIENT)
    );
    Ok(())
}

/// The CAU1 clock bound is the reservation, its sample and the deadline.
#[test]
fn the_reset_evidence_carries_the_clock_bound() -> TestResult {
    let a = applied()?;
    let evidence = evidence_of(&a)?;
    let bound = &evidence.as_input().clock_bound;
    assert_eq!(bound.reservation_id, a.found.reservation_id);
    assert_eq!(bound.reservation_sample_micros, a.found.sample_micros);
    assert_eq!(bound.decision_bound_micros, EXPIRES);
    Ok(())
}

/// The decision row of `leaf`.
fn row_of(rows: &[CommunityDecisionRowV1], leaf: Hash) -> Fallible<CommunityDecisionRowV1> {
    Ok(*rows
        .iter()
        .find(|row| row.leaf_grant_id == leaf)
        .ok_or("no decision row")?)
}

/// The CAU1 holds exactly the administrative and the metadata decisions, each
/// with its digest and request digest, and the key binds the metadata one.
#[test]
fn the_reset_evidence_holds_the_two_decisions() -> TestResult {
    let a = applied()?;
    let evidence = evidence_of(&a)?;
    let rows = &evidence.as_input().decision_rows;
    assert_eq!(rows.len(), 2);
    let administrative = row_of(rows, DATA_LEAF)?;
    let metadata = row_of(rows, METADATA_LEAF)?;
    assert_eq!(administrative.decision_digest, a.found.authorization_digest);
    assert_eq!(
        administrative.request_digest,
        a.found.administrative_request
    );
    assert_eq!(metadata.decision_digest, a.found.metadata_decision);
    assert_eq!(metadata.request_digest, a.found.metadata_request);
    let intent = reset_key(&a.case)?.intent().as_input();
    assert_eq!(intent.authority_request_digest, metadata.request_digest);
    assert_eq!(intent.evidence_not_after_micros, HORIZON);
    assert_eq!(intent.generation, GENERATION);
    Ok(())
}

/// The decision rows are sorted whichever order the decisions come in.
#[test]
fn the_decision_rows_are_sorted() {
    let row = |digest: u8| CommunityDecisionRowV1 {
        decision_digest: hash(digest),
        request_digest: hash(9),
        leaf_grant_id: hash(9),
        authority_timeline: target(),
        head_seq: 1,
        revocation_epoch: 1,
        policy_revision: hash(9),
    };
    for pair in [[row(1), row(2)], [row(2), row(1)]] {
        let digests: Vec<Hash> = ordered_rows(pair)
            .iter()
            .map(|row| row.decision_digest)
            .collect();
        assert_eq!(digests, [hash(1), hash(2)]);
    }
}

/// Sealing under the retained key fails once the reset has closed it.
fn seal_after_close(applied: &mut Applied) -> Fallible<Option<Error>> {
    let id = retained_reset(&applied.case)?.sealed.metadata_key;
    let domain = &mut applied.case.domain.world.domain;
    let scope = CommunityMetadataScopeV1::new(CommunityMetadataScopeInputV1 {
        store_incarnation: domain.store_incarnation,
        metadata_anchor_timeline: target(),
        metadata_anchor_generation: GENERATION,
        protection_operation_id: id,
        scope_members: CommunityScopeMembersV1::from_members(&[]),
        metadata_not_after_micros: HORIZON,
    })?;
    let key = domain.keys.get_mut(&id).ok_or("no metadata key")?;
    Ok(key
        .seal(&scope, CommunityMetadataSchemaV1::Cqo1, b"x")
        .err())
}

/// The metadata key is closed for encryption once its records are sealed.
#[test]
fn the_reset_key_is_closed_after_sealing() -> TestResult {
    let mut a = applied()?;
    assert_eq!(seal_after_close(&mut a)?, Some(Error::CapacityExhausted));
    Ok(())
}

/// A reset and its receipt.
fn after_reset() -> Fallible<(QuarantineCase, CommunityQuarantineReceiptV1)> {
    let mut case = seeded(Revocation::None)?;
    let receipt = reset(&mut case, &Claim::of_seeded())??;
    Ok((case, receipt))
}

/// The seeded claim retried; its refusal, if any.
fn retry(case: &mut QuarantineCase) -> Fallible<Option<Error>> {
    Ok(reset(case, &Claim::of_seeded())?.err())
}

/// The retained reset of `case`, mutably.
fn retained_mut(
    case: &mut QuarantineCase,
) -> Fallible<&mut crate::community::quarantine::CommittedQuarantineControlV1> {
    Ok(case
        .domain
        .world
        .domain
        .quarantine_controls
        .get_mut(&(target(), CONTROL))
        .ok_or("no retained reset")?)
}

/// Remove the retained reset's metadata key from the vault.
fn drop_key(case: &mut QuarantineCase) -> Fallible<VaultKeyV1> {
    let id = retained_reset(case)?.sealed.metadata_key;
    Ok(case.domain.world.domain.keys.remove(&id).ok_or("no key")?)
}

/// Empty the retained reset's sealed record list.
fn clear_records(case: &mut QuarantineCase) -> TestResult {
    let RetainedControlV1::Reset(held) = &mut retained_mut(case)?.kind else {
        return Err("not a reset".into());
    };
    held.sealed.records.clear();
    Ok(())
}

/// Replace the retained receipt's CQO1 with one that expires at `horizon`.
fn retained_outcome_at(case: &mut QuarantineCase, horizon: u64) -> TestResult {
    let retained = retained_mut(case)?;
    let other = CommunityQuarantineOutcomeV1::new(CommunityQuarantineOutcomeInputV1 {
        control_operation_id: CONTROL,
        control_request_digest: retained.receipt.request_digest(),
        prior_ledger_digest: Some(HEAD),
        selected_ledger_digest: retained.receipt.selected_ledger_digest(),
        disposition: CommunityQuarantineDispositionV1::Applied,
        evidence_not_after_micros: horizon,
    })?;
    retained.receipt.outcome = other.to_canonical_cbor();
    Ok(())
}

const GONE: Option<Error> = Some(Error::EvidenceUnavailable);

/// A retry whose key is gone gives 12.
#[test]
fn a_retry_with_the_key_gone_gives_12() -> TestResult {
    let (mut case, _) = after_reset()?;
    drop_key(&mut case)?;
    assert_eq!(retry(&mut case)?, GONE);
    Ok(())
}

/// Gone records or key give 12 before an expired CQO1 gives 13.
#[test]
fn a_retry_with_the_key_gone_and_the_outcome_expired_gives_12() -> TestResult {
    let (mut case, _) = after_reset()?;
    drop_key(&mut case)?;
    retained_outcome_at(&mut case, NOW)?;
    assert_eq!(retry(&mut case)?, GONE);
    Ok(())
}

/// An empty record list gives 12, also when the CQO1 has expired.
#[test]
fn a_retry_without_sealed_records_gives_12() -> TestResult {
    let (mut case, _) = after_reset()?;
    clear_records(&mut case)?;
    assert_eq!(retry(&mut case)?, GONE);
    retained_outcome_at(&mut case, NOW)?;
    assert_eq!(retry(&mut case)?, GONE);
    Ok(())
}

/// With records and key present, a sample at or after the CQO1 horizon
/// gives 13, before the record is opened.
#[test]
fn a_retry_at_the_outcome_horizon_gives_13() -> TestResult {
    let (mut case, _) = after_reset()?;
    retained_outcome_at(&mut case, NOW)?;
    assert_eq!(retry(&mut case)?, Some(Error::EvidenceExpired));
    Ok(())
}

/// A live CQO1 that is not the sealed one gives 12.
#[test]
fn a_retry_whose_sealed_outcome_differs_gives_12() -> TestResult {
    let (mut case, _) = after_reset()?;
    retained_outcome_at(&mut case, HORIZON + 1)?;
    assert_eq!(retry(&mut case)?, GONE);
    Ok(())
}

/// A retry with everything present returns the original receipt.
#[test]
fn a_retry_with_everything_present_returns_the_receipt() -> TestResult {
    let (mut case, receipt) = after_reset()?;
    assert_eq!(reset(&mut case, &Claim::of_seeded())??, receipt);
    Ok(())
}

/// The room check of the staged reset under a policy whose metadata
/// horizon is `horizon`.
fn room_under(case: &mut QuarantineCase, horizon: u64) -> Fallible<Result<(), Error>> {
    let authority = staged(case, &Setup::standard())?.authority;
    let setup = Setup::standard().with(|s| s.metadata_not_after = Some(horizon));
    with_call(
        case,
        &Claim::of_seeded(),
        &setup,
        |domain, context, _, _, _| domain.check_reset_room(context, &authority),
    )
}

/// A deadline `B` after the metadata horizon gives 13.
#[test]
fn a_deadline_after_the_metadata_horizon_gives_13() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    assert_eq!(
        room_under(&mut case, EXPIRES - 1)?,
        Err(Error::EvidenceExpired)
    );
    Ok(())
}

/// A deadline at the metadata horizon fits.
#[test]
fn a_deadline_at_the_metadata_horizon_applies() -> TestResult {
    let mut case = seeded(Revocation::None)?;
    assert_eq!(room_under(&mut case, EXPIRES)?, Ok(()));
    Ok(())
}

/// Fill the domain's key vault with metadata keys up to `count` keys.
fn fill_keys(domain: &mut MemoryCommunityDomainV1, count: u64) -> TestResult {
    while (domain.keys.len() as u64) < count {
        let key = metadata_key(&MetadataFactsV1 {
            control_operation_id: [0x77; 16],
            timeline: target(),
            generation: GENERATION,
            anchor: (target(), GENERATION),
            horizon: HORIZON,
            authority_request_digest: hash(1),
        })?;
        domain
            .keys
            .insert(key.intent().as_input().protection_operation_id, key);
    }
    Ok(())
}

/// The seeded case with a key vault holding `count` keys.
fn with_keys(count: u64) -> Fallible<QuarantineCase> {
    let mut case = seeded(Revocation::None)?;
    fill_keys(&mut case.domain.world.domain, count)?;
    Ok(case)
}

/// A key vault at the store-wide bound refuses the reset with 14 and
/// writes nothing.
#[test]
fn a_full_key_vault_refuses_the_reset() -> TestResult {
    let mut case = with_keys(COMMUNITY_MAXIMUM_STORE_KEYS_V1)?;
    let before = untouched(&case)?;
    assert_eq!(retry(&mut case)?, Some(Error::CapacityExhausted));
    assert_eq!(untouched(&case)?, before);
    Ok(())
}

/// A key vault one key short of the bound still resets.
#[test]
fn a_key_vault_one_short_of_the_bound_resets() -> TestResult {
    let mut case = with_keys(COMMUNITY_MAXIMUM_STORE_KEYS_V1 - 1)?;
    retry(&mut case)?;
    assert!(retained_reset(&case).is_ok());
    Ok(())
}

/// The bounds in order and at their edges.
#[test]
fn the_reset_room_judges_the_key_bound_then_the_horizon() {
    let full = COMMUNITY_MAXIMUM_STORE_KEYS_V1;
    assert_eq!(reset_room(full - 1, 5, 5), Ok(()));
    assert_eq!(reset_room(full, 5, 5), Err(Error::CapacityExhausted));
    assert_eq!(reset_room(full, 6, 5), Err(Error::CapacityExhausted));
    assert_eq!(reset_room(0, 6, 5), Err(Error::EvidenceExpired));
}
