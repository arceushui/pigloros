//! Public-interface tests for the TPS1 continuity rules that the CTP1 trust admission and the
//! pin check apply along a policy chain.

use crate::support::TestResult;
use ed25519_dalek::{Signer as _, SigningKey};
use pos_conformance::{
    check_conformance_trust_pins_v1, check_minimum_protocol_v1, check_trust_snapshot_successor_v1,
    conformance_revoked_key_id_v1, draft_trust_policy_snapshot_bytes_v1,
    trust_snapshot_host_operator_root_v1, trust_snapshot_single_root_v1,
    ConformanceArtifactRefusalV1, ConformanceKeyRefusalV1,
    ConformanceTrustAdmissionErrorV1 as AdmissionError, ConformanceTrustAdmissionPortV1,
    ConformanceTrustAdmissionV1, ConformanceTrustAnchorV1, ConformanceTrustPinErrorV1 as PinError,
    ConformanceTrustPolicyV1, ConformanceTrustRoleV1,
    ConformanceTrustSnapshotContinuityErrorV1 as Continuity, MinimumArtifactVersionV1,
    TrustPolicyRootV1, TrustPolicySnapshotContractErrorV1, TrustPolicySnapshotV1,
    MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use pos_crypto::dsse::key_id_v1;

/// 2027-01-15T08:00:00Z.
const NOW: i64 = 1_800_000_000;
const VALID_THROUGH: &str = "2029-01-01T00:00:00Z";
const OPERATOR: u8 = 200;
const NEW_OPERATOR: u8 = 201;
const REPORTER: u8 = 2;
const REPORT: [u8; 32] = [0x11; 32];
const EVALUATOR: [u8; 32] = [0x22; 32];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes()
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

fn minimum(artifact_kind: &str, semantic_version: &str) -> MinimumArtifactVersionV1 {
    MinimumArtifactVersionV1 {
        artifact_kind: artifact_kind.to_owned(),
        semantic_version: semantic_version.to_owned(),
    }
}

/// The TPS1 `record`, signed with `seed`.
fn sealed(mut record: TrustPolicySnapshotV1, seed: u8) -> TestResult<Vec<u8>> {
    record.operator_signature = key(seed)
        .sign(&record.operator_signature_message_v1()?)
        .to_bytes();
    Ok(record.to_canonical_cbor()?)
}

/// An epoch-1 TPS1 whose only root is the operator key.
fn first_record() -> TrustPolicySnapshotV1 {
    TrustPolicySnapshotV1 {
        policy_id: "conformance-trust".to_owned(),
        epoch: 1,
        effective_timeline_position: 0,
        trust_roots: vec![TrustPolicyRootV1 {
            key_id: "deployment-operator".to_owned(),
            root_version: 1,
            algorithm: "Ed25519".to_owned(),
            public_key: public(OPERATOR),
        }],
        revoked_key_ids: vec!["held-key".to_owned()],
        revoked_artifact_digests: vec![[5; 32]],
        minimum_versions: vec![minimum("execution-profile", "1.0.0")],
        offline_valid_through: VALID_THROUGH.to_owned(),
        previous_snapshot_digest: None,
        operator_signature: [0; 64],
    }
}

fn first() -> TestResult<Vec<u8>> {
    sealed(first_record(), OPERATOR)
}

/// The successor of the TPS1 `previous` one epoch later, after `edit`.
fn next_record(
    previous: &[u8],
    edit: impl FnOnce(&mut TrustPolicySnapshotV1),
) -> TestResult<TrustPolicySnapshotV1> {
    let mut record = TrustPolicySnapshotV1::from_canonical_cbor(previous)?;
    record.epoch += 1;
    record.previous_snapshot_digest = Some(digest(previous));
    edit(&mut record);
    Ok(record)
}

fn next(previous: &[u8], edit: impl FnOnce(&mut TrustPolicySnapshotV1)) -> TestResult<Vec<u8>> {
    sealed(next_record(previous, edit)?, OPERATOR)
}

/// A CTP1 chain signed by the operator key, one epoch per TPS1 of `snapshots`, after `edit`,
/// which is given the zero-based epoch.
fn chain_with(
    snapshots: &[&[u8]],
    edit: impl Fn(usize, &mut ConformanceTrustPolicyV1),
) -> TestResult<Vec<Vec<u8>>> {
    let mut chain: Vec<Vec<u8>> = Vec::new();
    let mut signer = OPERATOR;
    for (index, snapshot) in snapshots.iter().enumerate() {
        let mut policy = ConformanceTrustPolicyV1 {
            policy_id: "conformance-trust".to_owned(),
            epoch: u64::try_from(index)? + 1,
            previous_policy_digest: chain.last().map(|bytes| digest(bytes)),
            trust_policy_snapshot_digest: digest(snapshot),
            evaluator_release_roots: Vec::new(),
            report_signing_roots: vec![public(REPORTER)],
            history_signing_roots: Vec::new(),
            trap_reproduction_roots: Vec::new(),
            non_interference_evidence_roots: Vec::new(),
            revocation_set_root: None,
            minimum_evaluator_protocol_version: "1.0.0".to_owned(),
            offline_valid_through: "2028-01-01T00:00:00Z".to_owned(),
            next_operator_public_key: None,
            operator_signature: [0; 64],
        };
        edit(index, &mut policy);
        policy.operator_signature = key(signer)
            .sign(&policy.operator_signature_message_v1()?)
            .to_bytes();
        if policy.next_operator_public_key.is_some() {
            signer = NEW_OPERATOR;
        }
        chain.push(policy.to_canonical_cbor()?);
    }
    Ok(chain)
}

fn chain(snapshots: &[&[u8]]) -> TestResult<Vec<Vec<u8>>> {
    chain_with(snapshots, |_, _| {})
}

fn slices(owned: &[Vec<u8>]) -> Vec<&[u8]> {
    owned.iter().map(Vec::as_slice).collect()
}

fn anchor(policy: &[u8]) -> TestResult<ConformanceTrustAnchorV1> {
    Ok(ConformanceTrustAnchorV1 {
        epoch: ConformanceTrustPolicyV1::from_canonical_cbor(policy)?.epoch,
        policy_digest: digest(policy),
    })
}

type Loaded = Result<ConformanceTrustAdmissionV1<'static>, AdmissionError>;

/// The admission of `chain` over `snapshots`, pinned at `mark`.
fn load_at(chain: &[Vec<u8>], snapshots: &[&[u8]], mark: &[u8]) -> TestResult<Loaded> {
    Ok(ConformanceTrustAdmissionV1::from_chain_v1(
        &slices(chain),
        snapshots,
        &[],
        &public(OPERATOR),
        anchor(mark)?,
        NOW,
    ))
}

/// The admission of `chain` over `snapshots`, pinned at its oldest policy.
fn load(chain: &[Vec<u8>], snapshots: &[&[u8]]) -> TestResult<Loaded> {
    load_at(chain, snapshots, &chain[0])
}

/// The admission of one epoch per TPS1 of `snapshots`, with those snapshots supplied.
fn over(snapshots: &[&[u8]]) -> TestResult<Loaded> {
    load(&chain(snapshots)?, snapshots)
}

fn reporter(trust: &ConformanceTrustAdmissionV1) -> Result<[u8; 32], ConformanceKeyRefusalV1> {
    trust
        .admit_key(
            ConformanceTrustRoleV1::ReportSigning,
            &key_id_v1(&key(REPORTER).verifying_key()),
        )
        .map(|key| key.to_bytes())
}

#[test]
fn epochs_may_bind_one_snapshot_or_its_successor() -> TestResult {
    let s1 = first()?;
    let trust = over(&[&s1, &s1])??;
    assert_eq!(reporter(&trust), Ok(public(REPORTER)));

    let revoked = conformance_revoked_key_id_v1(&key_id_v1(&key(REPORTER).verifying_key()));
    let s2 = next(&s1, |record| {
        record.epoch = 7;
        record.revoked_key_ids.insert(0, revoked);
        record.revoked_artifact_digests.push([6; 32]);
        record.minimum_versions = vec![
            minimum("execution-profile", "2.0.0"),
            minimum("fixture-provider-package", "1.0.0"),
        ];
    })?;
    let trust = over(&[&s1, &s2])??;
    assert_eq!(reporter(&trust), Err(ConformanceKeyRefusalV1::Revoked));

    let same_precedence = next(&s1, |record| {
        record.minimum_versions = vec![minimum("execution-profile", "1.0.0+rebuilt")];
    })?;
    assert!(over(&[&s1, &same_precedence])?.is_ok());
    Ok(())
}

#[test]
fn a_snapshot_that_is_not_a_successor_is_refused() -> TestResult {
    let s1 = first()?;
    let s2 = next(&s1, |_| {})?;
    let s3 = next(&s2, |_| {})?;
    let cases = [
        (next(&s1, |record| record.epoch = 1)?, Continuity::Epoch),
        (
            next(&s1, |record| "other".clone_into(&mut record.policy_id))?,
            Continuity::PolicyId,
        ),
        (
            next(&s1, |record| record.revoked_key_ids.clear())?,
            Continuity::RevokedKeyDropped,
        ),
        (
            next(&s1, |record| {
                record.revoked_artifact_digests = vec![[6; 32]];
            })?,
            Continuity::RevokedArtifactDropped,
        ),
        (
            next(&s1, |record| {
                record.minimum_versions = vec![minimum("fixture-provider-package", "9.0.0")];
            })?,
            Continuity::MinimumVersionDropped,
        ),
        (
            next(&s1, |record| {
                record.minimum_versions = vec![minimum("execution-profile", "1.0.0-rc.1")];
            })?,
            Continuity::MinimumVersionLowered,
        ),
    ];
    for (later, expected) in cases {
        assert_eq!(
            over(&[&s1, &later])?,
            Err(AdmissionError::SnapshotContinuity(expected))
        );
    }
    let not_successor = Err(AdmissionError::SnapshotContinuity(Continuity::NotSuccessor));
    // A skipped snapshot is not made up for by supplying it.
    let skipping = chain(&[&s1, &s3])?;
    assert_eq!(load(&skipping, &[&s1, &s2, &s3])?, not_successor);
    assert_eq!(over(&[&s1, &s2, &s1])?, not_successor);
    Ok(())
}

#[test]
fn every_bound_snapshot_is_needed_and_no_other_is_read() -> TestResult {
    let s1 = first()?;
    let s2 = next(&s1, |_| {})?;
    let both = chain(&[&s1, &s2])?;
    let missing = Err(AdmissionError::SnapshotMissing);
    // The current snapshot, and one that only an epoch before the anchor binds.
    assert_eq!(load(&both, &[&s1])?, missing);
    assert_eq!(load_at(&both, &[&s2], &both[1])?, missing);
    // Order does not matter, and an extra record is never decoded.
    let junk: &[u8] = b"not TPS1";
    assert!(load(&both, &[junk, &s2, &s1])?.is_ok());

    let oversized = vec![0; MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1 + 1];
    let binds_oversized = chain(&[&oversized])?;
    assert_eq!(load(&binds_oversized, &[&oversized])?, missing);
    let binds_junk = chain(&[junk])?;
    assert_eq!(
        load(&binds_junk, &[junk])?,
        Err(AdmissionError::Snapshot(
            TrustPolicySnapshotContractErrorV1::InvalidEncoding
        ))
    );
    Ok(())
}

#[test]
fn an_unanchored_chain_needs_its_snapshots_but_not_their_continuity() -> TestResult {
    let s1 = first()?;
    let s2 = next(&s1, |record| record.revoked_key_ids.clear())?;
    let both = chain(&[&s1, &s2])?;
    let elsewhere = chain(&[&s2])?;
    assert_eq!(
        load_at(&both, &[&s1], &elsewhere[0])?,
        Err(AdmissionError::SnapshotMissing)
    );
    let trust = load_at(&both, &[&s1, &s2], &elsewhere[0])??;
    assert_eq!(reporter(&trust), Err(ConformanceKeyRefusalV1::RolledBack));
    Ok(())
}

#[test]
fn an_operator_handover_needs_no_reader_rule_about_snapshot_roots() -> TestResult {
    let s1 = first()?;
    let s2 = sealed(
        next_record(&s1, |record| {
            record.trust_roots[0].public_key = public(NEW_OPERATOR);
        })?,
        NEW_OPERATOR,
    )?;
    for later in [&s2, &s1] {
        let chain = chain_with(&[&s1, &s1, later], |index, policy| {
            if index == 1 {
                policy.next_operator_public_key = Some(public(NEW_OPERATOR));
            }
        })?;
        let trust = load(&chain, &[&s1, later])??;
        assert_eq!(reporter(&trust), Ok(public(REPORTER)));
    }
    Ok(())
}

#[test]
fn a_record_bound_by_digest_needs_no_valid_signature() -> TestResult {
    let mut record = first_record();
    record.operator_signature = [1; 64];
    let unsigned = record.to_canonical_cbor()?;
    assert!(over(&[&unsigned])?.is_ok());
    Ok(())
}

#[test]
fn the_minimum_evaluator_protocol_version_never_falls_along_the_chain() -> TestResult {
    let s1 = first()?;
    let versions = |versions: [&'static str; 2]| {
        chain_with(&[&s1, &s1], move |index, policy| {
            versions[index].clone_into(&mut policy.minimum_evaluator_protocol_version);
        })
    };
    let lowered = versions(["2.0.0", "1.9.9"])?;
    let refusal = Err(AdmissionError::MinimumProtocolLowered);
    assert_eq!(load(&lowered, &[&s1])?, refusal);
    // A link before the anchor counts too.
    assert_eq!(load_at(&lowered, &[&s1], &lowered[1])?, refusal);
    for kept in [["2.0.0", "2.0.0"], ["2.0.0", "2.0.1"], ["2.0.0", "2.0.0+a"]] {
        assert!(load(&versions(kept)?, &[&s1])?.is_ok(), "{kept:?}");
    }
    let [older, newer] = [&lowered[0], &lowered[1]]
        .map(|bytes| ConformanceTrustPolicyV1::from_canonical_cbor(bytes));
    assert_eq!(check_minimum_protocol_v1(&newer?, &older?), Ok(()));
    Ok(())
}

#[test]
fn the_current_snapshot_revokes_reports_and_evaluator_binaries() -> TestResult {
    let s1 = first()?;
    for (revoked, refusal) in [
        (REPORT, ConformanceArtifactRefusalV1::RevokedReport),
        (
            EVALUATOR,
            ConformanceArtifactRefusalV1::RevokedEvaluatorBinary,
        ),
    ] {
        let s2 = next(&s1, |record| {
            record.revoked_artifact_digests = vec![[5; 32], revoked];
        })?;
        // A successor keeps the entry, so it stays refused under later snapshots.
        let s3 = next(&s2, |_| {})?;
        for snapshots in [vec![&s1[..], &s2], vec![&s1[..], &s2, &s3]] {
            let chain = chain(&snapshots)?;
            let trust = load(&chain, &snapshots)??;
            assert_eq!(
                trust.check_artifact_revocation(&REPORT, &EVALUATOR),
                Err(refusal)
            );
            // Trust at issue and checkpoints do not read the list.
            assert_eq!(trust.is_checkpoint_revoked(&revoked), Ok(false));
            assert!(trust
                .admit_key_issued_v1(
                    &digest(&chain[0]),
                    ConformanceTrustRoleV1::ReportSigning,
                    &key_id_v1(&key(REPORTER).verifying_key()),
                )
                .is_ok());
        }
    }
    let trust = over(&[&s1])??;
    assert_eq!(trust.check_artifact_revocation(&REPORT, &EVALUATOR), Ok(()));
    Ok(())
}

/// The pin check of `chain`, anchored at its policy `mark`, with `checkpoint` naming one.
fn pins(
    chain: &[Vec<u8>],
    snapshots: &[&[u8]],
    mark: &[u8],
    checkpoint: Option<&[u8]>,
) -> TestResult<Result<(), PinError>> {
    Ok(check_conformance_trust_pins_v1(
        &slices(chain),
        snapshots,
        &public(OPERATOR),
        anchor(mark)?,
        checkpoint.map(digest),
    ))
}

#[test]
fn the_pin_check_applies_continuity_to_the_whole_committed_chain() -> TestResult {
    let s1 = first()?;
    let dropping = next(&s1, |record| record.revoked_key_ids.clear())?;
    let good = chain(&[&s1, &s1])?;
    assert_eq!(pins(&good, &[&s1], &good[0], None)?, Ok(()));
    assert_eq!(pins(&good, &[&s1], &good[0], Some(&good[1]))?, Ok(()));
    assert_eq!(
        pins(&good, &[&s1], &good[1], Some(&good[0]))?,
        Err(PinError::AnchorNotOnChain)
    );
    assert_eq!(
        pins(&good, &[&s1], &good[0], Some(b"elsewhere"))?,
        Err(PinError::CheckpointPolicyNotOnChain)
    );
    assert_eq!(
        pins(&good, &[], &good[0], None)?,
        Err(PinError::Continuity(AdmissionError::SnapshotMissing))
    );
    let broken = chain(&[&s1, &dropping])?;
    let refusal = Err(PinError::Continuity(AdmissionError::SnapshotContinuity(
        Continuity::RevokedKeyDropped,
    )));
    assert_eq!(pins(&broken, &[&s1, &dropping], &broken[0], None)?, refusal);
    // An epoch after the checkpoint's policy is checked too.
    assert_eq!(
        pins(&broken, &[&s1, &dropping], &broken[0], Some(&broken[0]))?,
        refusal
    );
    let outliving = chain_with(&[&s1, &s1], |index, policy| {
        [VALID_THROUGH, "2029-06-01T00:00:00Z"][index]
            .clone_into(&mut policy.offline_valid_through);
    })?;
    assert_eq!(
        pins(&outliving, &[&s1], &outliving[0], None)?,
        Err(PinError::Continuity(AdmissionError::PolicyOutlivesSnapshot))
    );
    let lowered = chain_with(&[&s1, &s1], |index, policy| {
        ["2.0.0", "1.0.0"][index].clone_into(&mut policy.minimum_evaluator_protocol_version);
    })?;
    assert_eq!(
        pins(&lowered, &[&s1], &lowered[0], None)?,
        Err(PinError::Continuity(AdmissionError::MinimumProtocolLowered))
    );
    Ok(())
}

#[test]
fn the_pin_check_needs_every_snapshot_to_be_continuable() -> TestResult {
    let mut two_roots = first_record();
    let mut second_root = two_roots.trust_roots[0].clone();
    second_root.key_id = "plugin-root".to_owned();
    second_root.public_key = public(NEW_OPERATOR);
    two_roots.trust_roots.push(second_root);
    let mut linked_first = first_record();
    linked_first.previous_snapshot_digest = Some([1; 32]);
    let mut unlinked_later = first_record();
    unlinked_later.epoch = 2;
    for (record, seed) in [
        (two_roots, OPERATOR),
        (first_record(), NEW_OPERATOR),
        (linked_first, OPERATOR),
        (unlinked_later, OPERATOR),
    ] {
        assert_eq!(trust_snapshot_single_root_v1(&record), None);
        let snapshot = sealed(record, seed)?;
        let chain = chain(&[&snapshot])?;
        assert_eq!(
            pins(&chain, &[&snapshot], &chain[0], None)?,
            Err(PinError::SnapshotRoot)
        );
    }
    let draft = draft_trust_policy_snapshot_bytes_v1()?;
    let drafted = chain(&[&draft])?;
    assert_eq!(pins(&drafted, &[&draft], &drafted[0], None)?, Ok(()));
    let record = TrustPolicySnapshotV1::from_canonical_cbor(&first()?)?;
    assert_eq!(
        trust_snapshot_single_root_v1(&record),
        Some(public(OPERATOR))
    );
    Ok(())
}

/// A deployment host's record, with an `erasure-bundle/` root beside the operator root, is not
/// one a CTP1 may bind, though its operator root is found.
#[test]
fn a_record_with_a_bundle_root_has_a_host_operator_root_and_no_single_root() -> TestResult {
    let mut record = first_record();
    let mut bundle_root = record.trust_roots[0].clone();
    bundle_root.key_id = "erasure-bundle/vm1".to_owned();
    bundle_root.public_key = public(NEW_OPERATOR);
    record.trust_roots.push(bundle_root);
    let snapshot = sealed(record.clone(), OPERATOR)?;
    let signed = TrustPolicySnapshotV1::from_canonical_cbor(&snapshot)?;
    assert_eq!(trust_snapshot_single_root_v1(&signed), None);
    assert_eq!(
        trust_snapshot_host_operator_root_v1(&signed),
        Some(public(OPERATOR))
    );
    let chain = chain(&[&snapshot])?;
    assert_eq!(
        pins(&chain, &[&snapshot], &chain[0], None)?,
        Err(PinError::SnapshotRoot)
    );

    // The bundle root's signature is not the operator root's.
    let foreign = sealed(record.clone(), NEW_OPERATOR)?;
    let foreign = TrustPolicySnapshotV1::from_canonical_cbor(&foreign)?;
    assert_eq!(trust_snapshot_host_operator_root_v1(&foreign), None);

    let mut unlinked = record.clone();
    unlinked.epoch = 2;
    let unlinked = sealed(unlinked, OPERATOR)?;
    let unlinked = TrustPolicySnapshotV1::from_canonical_cbor(&unlinked)?;
    assert_eq!(trust_snapshot_host_operator_root_v1(&unlinked), None);

    let mut two_operators = record.clone();
    two_operators.trust_roots[1].key_id = "plugin-root".to_owned();
    assert_eq!(trust_snapshot_host_operator_root_v1(&two_operators), None);
    record.trust_roots.remove(0);
    assert_eq!(trust_snapshot_host_operator_root_v1(&record), None);
    Ok(())
}

#[test]
fn every_new_error_has_its_own_message() -> TestResult {
    let s1 = first()?;
    let record = TrustPolicySnapshotV1::from_canonical_cbor(&s1)?;
    assert_eq!(
        check_trust_snapshot_successor_v1(&record, &digest(&s1), &record),
        Err(Continuity::NotSuccessor)
    );
    let inner = [
        Continuity::NotSuccessor,
        Continuity::Epoch,
        Continuity::PolicyId,
        Continuity::RevokedKeyDropped,
        Continuity::RevokedArtifactDropped,
        Continuity::MinimumVersionDropped,
        Continuity::MinimumVersionLowered,
    ]
    .map(|error| error.to_string());
    let outer = [
        AdmissionError::SnapshotMissing.to_string(),
        AdmissionError::SnapshotContinuity(Continuity::Epoch).to_string(),
        AdmissionError::MinimumProtocolLowered.to_string(),
        PinError::Continuity(AdmissionError::SnapshotMissing).to_string(),
        PinError::SnapshotRoot.to_string(),
        PinError::CheckpointPolicyNotOnChain.to_string(),
        PinError::AnchorNotOnChain.to_string(),
    ];
    let all: std::collections::BTreeSet<&String> = inner.iter().chain(&outer).collect();
    assert_eq!(all.len(), inner.len() + outer.len());
    Ok(())
}
