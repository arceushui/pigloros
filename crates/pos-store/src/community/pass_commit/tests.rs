//! The Commit's records, derived from synthetic facts and two protected
//! records.

use pos_core::community_lifecycle::{
    community_inventory_commit_digest_v1, CommunityArtifactAdmissionV1, CommunityArtifactKindV1,
    CommunityArtifactOperationV1, CommunityArtifactPurposeV1, CommunityAuthorityEvidenceV1,
    CommunityClockBoundV1, CommunityCommitInputV1 as CommitFields, CommunityCommitV1,
    CommunityDecisionRowV1, CommunityInventoryRefV1, CommunityLifecycleErrorV1 as Error,
    CommunityMaterializationV1, CommunityMemberSlotsV1, CommunityNativeNodeReferenceV1,
    CommunityPassKeyV1, CommunityProducerBindingV1, CommunityRecordKindsV1,
    CommunityReservationInputV1, CommunityReservationV1,
};
use pos_core::{AuthorityTrustRootSealV1, Hash, TimelineId};
use ulid::Ulid;
use zeroize::Zeroizing;

use super::{
    build_commit_records, CommunityCommitFactsV1, CommunityCommitRecordNameV1,
    CommunityRecordProducerV1,
};
use crate::community::protection::{
    CommunityArtifactProtectorV1, CommunityProtectedRecordV1, CommunityProtectionCohortV1,
    CommunityRecordEvidenceV1,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SEAL: AuthorityTrustRootSealV1 = AuthorityTrustRootSealV1::for_composition_root();
const T: TimelineId = TimelineId::from_ulid(Ulid::from_bytes([1; 16]));
const G: [u8; 16] = [2; 16];
const INCARNATION: [u8; 16] = [3; 16];
const HORIZON: u64 = 5_000_000;
const GENERATION_HORIZON: u64 = 6_000_000;
const OUTCOME: u64 = 4_000_000;
const INVENTORY: u64 = 7;

const fn hash(byte: u8) -> Hash {
    Hash::from_bytes([byte; 32])
}

fn reservation() -> Result<CommunityReservationInputV1, Error> {
    Ok(CommunityReservationInputV1 {
        pass_key: CommunityPassKeyV1::new(T, G, 5)?,
        request_digest: hash(60),
        native_producer_ordinal: 9,
        predecessor_head_digest: hash(61),
        roster_digest: hash(62),
        prepared_input_set_digest: hash(63),
        profile_digest: hash(64),
        evidence_not_after_micros: OUTCOME,
    })
}

fn row(byte: u8) -> CommunityDecisionRowV1 {
    CommunityDecisionRowV1 {
        decision_digest: hash(byte),
        request_digest: hash(byte + 1),
        leaf_grant_id: hash(byte + 2),
        authority_timeline: T,
        head_seq: u64::from(byte),
        revocation_epoch: 1,
        policy_revision: hash(byte + 3),
    }
}

/// Two protected records of one cohort.
fn protected() -> Result<Vec<CommunityProtectedRecordV1>, Box<dyn std::error::Error>> {
    protected_for(CommunityArtifactPurposeV1::ExecutionState)
}

fn protected_for(
    purpose: CommunityArtifactPurposeV1,
) -> Result<Vec<CommunityProtectedRecordV1>, Box<dyn std::error::Error>> {
    let mut protector = CommunityArtifactProtectorV1::provision(
        &SEAL,
        CommunityProtectionCohortV1 {
            parent_operation: CommunityArtifactOperationV1::Pass(CommunityPassKeyV1::new(T, G, 5)?),
            timeline: T,
            generation: G,
            purpose,
            scope_set_digest: hash(40),
            scope_cover_digest: hash(41),
            evidence_not_after_micros: HORIZON,
            allowed_record_kinds: CommunityRecordKindsV1::empty()
                .with(CommunityArtifactKindV1::BoundedRecordBundle)
                .with(CommunityArtifactKindV1::ClassificationProof),
            member_slots: CommunityMemberSlotsV1::empty(),
            authority_request_digest: hash(42),
        },
    )?;
    let evidence = CommunityRecordEvidenceV1 {
        owner_binding_digest: hash(43),
        host_provenance_digest: hash(44),
        children: &[],
    };
    [b"bundle-a".as_slice(), b"bundle-b".as_slice()]
        .into_iter()
        .map(|plaintext| {
            protector
                .protect(
                    CommunityArtifactKindV1::BoundedRecordBundle,
                    plaintext,
                    evidence,
                )
                .map_err(Into::into)
        })
        .collect()
}

/// The facts of the Commit.
fn facts() -> Result<CommunityCommitFactsV1, Error> {
    Ok(CommunityCommitFactsV1 {
        store_incarnation: INCARNATION,
        reservation: reservation()?,
        sealed_result_digest: hash(70),
        selected_head_digest: hash(71),
        dependency_bundle_digest: hash(72),
        inventory_generation: INVENTORY,
        decision_rows: vec![row(20), row(10), row(10)],
        current_view_digest: hash(73),
        recipient_identity_digest: hash(74),
        clock_bound: CommunityClockBoundV1 {
            reservation_id: 1,
            reservation_sample_micros: 100,
            decision_bound_micros: 200,
        },
        generation_horizon_micros: GENERATION_HORIZON,
    })
}

fn node() -> CommunityNativeNodeReferenceV1 {
    CommunityNativeNodeReferenceV1 {
        store_incarnation: INCARNATION,
        producer_ordinal: 9,
        node_ordinal: 17,
        node_digest: hash(80),
    }
}

/// Names for the two records: the first produced by a node, the second by
/// the request.
fn names() -> [CommunityCommitRecordNameV1; 2] {
    names_of([*b"CSC1", *b"CPN1"])
}

/// Names for the two records with the given families.
fn names_of(magics: [[u8; 4]; 2]) -> [CommunityCommitRecordNameV1; 2] {
    [
        CommunityCommitRecordNameV1::new(
            magics[0],
            hash(81),
            8,
            (CommunityRecordProducerV1::Node(node()), hash(60)),
        ),
        CommunityCommitRecordNameV1::new(
            magics[1],
            hash(82),
            8,
            (CommunityRecordProducerV1::Request, hash(60)),
        ),
    ]
}

/// `H(M, x)` computed without the module's own hasher.
fn domain_digest(domain: &[u8], bytes: &[u8]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0]);
    hasher.update(bytes);
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

/// The CPC1 carries each field of an independent rebuild, its digest is the
/// preimage's and its inventory commitment is the published function's.
#[test]
fn the_commit_equals_an_independent_rebuild() -> TestResult {
    let records = protected()?;
    let facts = facts()?;
    let built = build_commit_records(&SEAL, &facts, &records, &names())?;
    let inventory =
        community_inventory_commit_digest_v1(T, G, INVENTORY, &refs_of(&records, true), &[])?;
    let expected = CommitFields {
        pass_key: CommunityPassKeyV1::new(T, G, 5)?,
        reservation_digest: CommunityReservationV1::new(reservation()?)?.digest(),
        sealed_result_digest: hash(70),
        selected_head_digest: hash(71),
        factual_range: None,
        dependency_commit_digest: hash(72),
        inventory_commit_digest: inventory,
        evidence_not_after_micros: OUTCOME,
    };
    let decoded = CommunityCommitV1::from_canonical_cbor(built.commit())?;
    assert!(*decoded.as_input() == expected);
    assert_eq!(built.inventory_commit_digest(), inventory);
    assert_eq!(
        built.commit_digest(),
        domain_digest(b"PiglorOS.Community.CPC1.v1", built.commit())
    );
    Ok(())
}

/// The CAU1 is the Commit's own: every field is the fact it was given, its
/// input identity is `H(CPC1)`, it has one object triple per record in
/// ascending order whatever the order of the records, and the decision rows
/// are sorted without the repeat.
#[test]
fn the_evidence_binds_the_commit_the_objects_and_the_rows() -> TestResult {
    let mut records = protected()?;
    records.sort_by_key(|record| std::cmp::Reverse(record.object_address()));
    let facts = facts()?;
    let built = build_commit_records(&SEAL, &facts, &records, &names())?;
    let decoded = CommunityAuthorityEvidenceV1::from_canonical_cbor(built.evidence())?;
    let input = decoded.as_input();
    assert_eq!(input.store_incarnation, INCARNATION);
    assert!(input.timeline == T && input.generation == G);
    assert_eq!(input.input_identity, built.commit_digest());
    assert!(
        input.operation == CommunityArtifactOperationV1::Pass(CommunityPassKeyV1::new(T, G, 5)?)
    );
    assert_eq!(input.inventory_generation, INVENTORY);
    assert_eq!(input.current_premise_digest, hash(73));
    assert_eq!(input.recipient_identity_digest, hash(74));
    assert!(input.clock_bound == facts.clock_bound);
    assert_eq!(input.evidence_not_after_micros, GENERATION_HORIZON);
    assert!(input.decision_rows == vec![row(10), row(20)]);
    let mut triples: Vec<_> = records
        .iter()
        .map(|record| {
            (
                record.object_address(),
                record.registration().fields().artifact_digest,
                record.registration().address(),
            )
        })
        .collect();
    triples.sort();
    assert_ne!(triples[0].0, records[0].object_address());
    let bound: Vec<_> = input
        .object_bindings
        .iter()
        .map(|row| {
            (
                row.object_address,
                row.artifact_digest,
                row.registration_address,
            )
        })
        .collect();
    assert_eq!(bound, triples);
    assert_eq!(built.evidence_digest(), decoded.digest());
    Ok(())
}

/// A COA1 carries every binding of its record and the CAU1.
fn assert_admission(
    admission: &CommunityArtifactAdmissionV1,
    record: &CommunityProtectedRecordV1,
    evidence_digest: Hash,
) {
    let fields = admission.as_input();
    let pass = record.registration().fields();
    assert_eq!(fields.protected_object_address, record.object_address());
    assert_eq!(fields.artifact_digest, pass.artifact_digest);
    assert_eq!(fields.registration_address, record.registration().address());
    assert_eq!(fields.owner_binding_digest, hash(43));
    assert_eq!(fields.scope_cover_digest, hash(41));
    assert_eq!(fields.evidence_not_after_micros, HORIZON);
    assert_eq!(fields.admission_inventory_generation, INVENTORY);
    assert_eq!(fields.authority_evidence_digest, evidence_digest);
}

/// A CMI1 carries the record's name, producer and registration and its
/// COA1's address.
fn assert_materialization(
    bytes: &[u8],
    record: &CommunityProtectedRecordV1,
    expected: (CommunityProducerBindingV1, [u8; 4], Hash),
    attestation: Hash,
) -> TestResult {
    let decoded = CommunityMaterializationV1::from_canonical_cbor(bytes)?;
    let fields = decoded.as_input();
    let pass = record.registration().fields();
    assert_eq!(fields.store_incarnation, INCARNATION);
    assert!(fields.timeline == T && fields.generation == G);
    assert_eq!(fields.record_magic, expected.1);
    assert_eq!(fields.logical_record_digest, expected.2);
    assert_eq!(fields.plaintext_length, 8);
    assert!(fields.producer == expected.0);
    assert_eq!(fields.scope_binding_digest, hash(41));
    assert_eq!(fields.evidence_not_after_micros, HORIZON);
    let reference = &fields.materialization;
    assert_eq!(reference.owner_reference, pass.owner_reference);
    assert_eq!(reference.artifact_class, pass.artifact_class);
    assert_eq!(reference.object_address, record.object_address());
    assert_eq!(reference.artifact_digest, pass.artifact_digest);
    assert_eq!(
        reference.registration_address,
        record.registration().address()
    );
    assert_eq!(reference.attestation_address, attestation);
    Ok(())
}

/// Each record has a COA1 over the CAU1's digest and a CMI1 that names its
/// COA1, its own scope cover and horizon, and its producer.
#[test]
fn each_record_has_an_admission_and_a_materialization() -> TestResult {
    let records = protected()?;
    let facts = facts()?;
    let built = build_commit_records(&SEAL, &facts, &records, &names())?;
    assert_eq!(built.admissions().len(), 2);
    assert_eq!(built.materializations().len(), 2);
    let expected = [
        (
            CommunityProducerBindingV1::Native(node()),
            *b"CSC1",
            hash(81),
        ),
        (
            CommunityProducerBindingV1::Control(hash(60)),
            *b"CPN1",
            hash(82),
        ),
    ];
    for (index, record) in records.iter().enumerate() {
        let admission = &built.admissions()[index];
        assert_admission(admission, record, built.evidence_digest());
        assert_materialization(
            &built.materializations()[index],
            record,
            expected[index],
            admission.digest(),
        )?;
    }
    Ok(())
}

/// The refs an independent derivation lists for `records`, each `required`
/// as given.
fn refs_of(records: &[CommunityProtectedRecordV1], required: bool) -> Vec<CommunityInventoryRefV1> {
    let mut refs: Vec<CommunityInventoryRefV1> = records
        .iter()
        .map(|record| CommunityInventoryRefV1 {
            artifact_class: record.registration().fields().artifact_class,
            artifact_digest: record.registration().fields().artifact_digest,
            registration_address: record.registration().address(),
            required,
        })
        .collect();
    refs.sort_by_key(|entry| {
        (
            entry.artifact_class,
            entry.artifact_digest,
            entry.registration_address,
        )
    });
    refs
}

/// The inventory commitment lists each registration with the `required` its
/// optionality derives: true for a required record and false for an optional
/// one.
#[test]
fn the_inventory_derives_required_from_the_registrations() -> TestResult {
    for (purpose, required, magics) in [
        (
            CommunityArtifactPurposeV1::ExecutionState,
            true,
            [*b"CSC1", *b"CPN1"],
        ),
        (
            CommunityArtifactPurposeV1::PresentationTrace,
            false,
            [*b"CAT1", *b"GCA1"],
        ),
    ] {
        let records = protected_for(purpose)?;
        let built = build_commit_records(&SEAL, &facts()?, &records, &names_of(magics))?;
        let expected = community_inventory_commit_digest_v1(
            T,
            G,
            INVENTORY,
            &refs_of(&records, required),
            &[],
        )?;
        assert_eq!(built.inventory_commit_digest(), expected);
        let other = community_inventory_commit_digest_v1(
            T,
            G,
            INVENTORY,
            &refs_of(&records, !required),
            &[],
        )?;
        assert_ne!(built.inventory_commit_digest(), other);
    }
    Ok(())
}

/// A registration listed twice has no inventory commitment.
#[test]
fn a_registration_listed_twice_is_refused() -> TestResult {
    let mut records = protected()?;
    let first = &records[0];
    let twin = CommunityProtectedRecordV1::from_parts(
        Zeroizing::new(first.object().to_vec()),
        first.object_address(),
        first.registration().clone(),
        hash(43),
        first.scope_cover_digest(),
        first.evidence_not_after_micros(),
    );
    records.push(twin);
    let [first_name, second_name] = names();
    let [repeat, _] = names();
    let names = [first_name, second_name, repeat];
    assert_eq!(
        build_commit_records(&SEAL, &facts()?, &records, &names).err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

/// Lists of different lengths are refused before any record is derived.
#[test]
fn a_misaligned_input_is_refused() -> TestResult {
    let records = protected()?;
    assert_eq!(
        build_commit_records(&SEAL, &facts()?, &records, &names()[..1]).err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

/// A name whose family is not its record's class, or whose digest or length
/// is zero, has no CMI1.
#[test]
fn a_name_that_cannot_materialize_is_refused() -> TestResult {
    let records = protected()?;
    let facts = facts()?;
    let producer = (CommunityRecordProducerV1::Request, hash(60));
    let cases = [
        (*b"CRR1", hash(82), 8, Error::InvalidBinding),
        (*b"CPN1", Hash::zero(), 8, Error::InvalidBinding),
        (*b"CPN1", hash(82), 0, Error::BoundsExceeded),
    ];
    for (magic, digest, length, expected) in cases {
        let names = [
            names().into_iter().next().ok_or("name")?,
            CommunityCommitRecordNameV1::new(magic, digest, length, producer),
        ];
        assert_eq!(
            build_commit_records(&SEAL, &facts, &records, &names).err(),
            Some(expected)
        );
    }
    Ok(())
}

/// A reservation with no native ordinal and a Commit with no sealed result
/// are refused by the CPC1.
#[test]
fn the_commit_refuses_a_broken_reservation_and_a_zero_link() -> TestResult {
    let records = protected()?;
    let mut broken = facts()?;
    broken.reservation.native_producer_ordinal = 0;
    assert_eq!(
        build_commit_records(&SEAL, &broken, &records, &names()).err(),
        Some(Error::InvalidBinding)
    );
    let mut zero = facts()?;
    zero.sealed_result_digest = Hash::zero();
    assert_eq!(
        build_commit_records(&SEAL, &zero, &records, &names()).err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

/// A Commit with no decision row has no CAU1.
#[test]
fn the_evidence_needs_a_decision_row() -> TestResult {
    let records = protected()?;
    let mut bare = facts()?;
    bare.decision_rows.clear();
    assert_eq!(
        build_commit_records(&SEAL, &bare, &records, &names()).err(),
        Some(Error::BoundsExceeded)
    );
    Ok(())
}

/// A COA1 that the CAU1 would not hold is never derived: the admission is
/// built over the CAU1's digest, so a CAU1 for other records differs.
#[test]
fn the_admissions_follow_the_evidence() -> TestResult {
    let records = protected()?;
    let first = build_commit_records(&SEAL, &facts()?, &records, &names())?;
    let mut other = facts()?;
    other.current_view_digest = hash(99);
    let second = build_commit_records(&SEAL, &other, &records, &names())?;
    assert_ne!(first.evidence_digest(), second.evidence_digest());
    assert_ne!(
        first.admissions()[0].digest(),
        second.admissions()[0].digest()
    );
    Ok(())
}
