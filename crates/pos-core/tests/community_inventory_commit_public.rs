//! ADR-129 R16.2(2) `InventoryCommit` digest at its public seam.
//!
//! Every expected preimage is built independently with `ciborium` from the
//! ADR field list, and the digest from the `H(M, bytes)` rule with `blake3`.
//! No published vector exists, so the oracle is this independent rebuild.

use ciborium::value::Value;
use pos_core::community_lifecycle::{
    community_inventory_commit_digest_v1 as inventory_digest,
    CommunityCommitInputV1 as CommitInput, CommunityCommitV1 as Commit,
    CommunityInventoryRefV1 as Ref, CommunityLifecycleErrorV1 as Error, CommunityPassKeyV1,
};
use pos_core::{ErasureArtifactClassV1 as Class, Hash, TimelineId};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;
type TestResult = Fallible<()>;

const fn hash(byte: u8) -> Hash {
    Hash::from_bytes([byte; 32])
}

fn uint(value: u64) -> Value {
    Value::Integer(value.into())
}

fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

fn encode(value: &Value) -> Fallible<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out)?;
    Ok(out)
}

fn adr_h(magic: &str, bytes: &[u8]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(format!("PiglorOS.Community.{magic}.v1\0").as_bytes());
    hasher.update(bytes);
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

fn timeline() -> TimelineId {
    TimelineId::from_ulid(ulid::Ulid::from_bytes(std::array::from_fn(|i| {
        u8::try_from(i).unwrap_or(0)
    })))
}

fn generation() -> [u8; 16] {
    std::array::from_fn(|i| 0x10 + u8::try_from(i).unwrap_or(0))
}

const fn entry(class: Class, digest: u8, address: u8, required: bool) -> Ref {
    Ref {
        artifact_class: class,
        artifact_digest: hash(digest),
        registration_address: hash(address),
        required,
    }
}

const fn two_refs() -> [Ref; 2] {
    [
        entry(Class::TimelineReplay, 0xa1, 0xb1, true),
        entry(Class::ConformanceReport, 0xa2, 0xb2, false),
    ]
}

fn expected(prior: u64, refs: &[Ref]) -> Fallible<Hash> {
    let rows = refs
        .iter()
        .map(|row| {
            Value::Array(vec![
                uint(u64::from(row.artifact_class)),
                bytes(row.artifact_digest.as_bytes()),
                bytes(row.registration_address.as_bytes()),
                Value::Bool(row.required),
            ])
        })
        .collect();
    let preimage = encode(&Value::Array(vec![
        bytes(&timeline().inner().to_bytes()),
        bytes(&generation()),
        uint(prior),
        uint(prior + 1),
        Value::Array(rows),
        Value::Array(vec![]),
    ]))?;
    Ok(adr_h("InventoryCommit", &preimage))
}

fn actual(prior: u64, refs: &[Ref]) -> Result<Hash, Error> {
    inventory_digest(timeline(), generation(), prior, refs, &[])
}

#[test]
fn the_digest_reproduces_an_independent_rebuild() -> TestResult {
    assert_eq!(actual(7, &two_refs())?, expected(7, &two_refs())?);
    assert_eq!(actual(0, &[])?, expected(0, &[])?);
    for prior in [
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        u64::from(u32::MAX),
        u64::MAX - 1,
    ] {
        assert_eq!(actual(prior, &two_refs())?, expected(prior, &two_refs())?);
    }
    Ok(())
}

#[test]
fn every_field_changes_the_digest() -> TestResult {
    let base = actual(7, &two_refs())?;
    let other = TimelineId::from_ulid(ulid::Ulid::from_bytes([9; 16]));
    assert_ne!(
        base,
        inventory_digest(other, generation(), 7, &two_refs(), &[])?
    );
    assert_ne!(
        base,
        inventory_digest(timeline(), [9; 16], 7, &two_refs(), &[])?
    );
    assert_ne!(base, actual(8, &two_refs())?);
    let mut flipped = two_refs();
    flipped[0].required = false;
    assert_ne!(base, actual(7, &flipped)?);
    assert_ne!(base, actual(7, &two_refs()[..1])?);
    Ok(())
}

#[test]
fn refs_sort_by_class_then_digest_then_address() -> TestResult {
    let by_class = [
        entry(Class::TimelineReplay, 9, 9, true),
        entry(Class::ReproManifest, 1, 1, true),
    ];
    let by_digest = [
        entry(Class::Export, 2, 1, true),
        entry(Class::Export, 1, 9, true),
    ];
    let by_address = [
        entry(Class::Export, 1, 2, true),
        entry(Class::Export, 1, 1, true),
    ];
    for unsorted in [by_class, by_digest, by_address] {
        assert_eq!(actual(7, &unsorted), Err(Error::InvalidBinding));
        let sorted = [unsorted[1], unsorted[0]];
        assert_eq!(actual(7, &sorted)?, expected(7, &sorted)?);
    }
    Ok(())
}

#[test]
fn duplicate_refs_are_refused() {
    let one = entry(Class::Export, 1, 1, true);
    assert_eq!(actual(7, &[one, one]), Err(Error::InvalidBinding));
    let flipped = Ref {
        required: false,
        ..one
    };
    assert_eq!(actual(7, &[one, flipped]), Err(Error::InvalidBinding));
}

#[test]
fn a_nonempty_disposition_list_is_refused() {
    let refused = inventory_digest(timeline(), generation(), 7, &two_refs(), &[hash(1)]);
    assert_eq!(refused, Err(Error::InvalidBinding));
}

#[test]
fn zero_identities_are_refused() {
    let zero = TimelineId::from_ulid(ulid::Ulid::from_bytes([0; 16]));
    assert_eq!(
        inventory_digest(zero, generation(), 7, &[], &[]),
        Err(Error::InvalidBinding)
    );
    assert_eq!(
        inventory_digest(timeline(), [0; 16], 7, &[], &[]),
        Err(Error::InvalidBinding)
    );
}

#[test]
fn the_generation_step_overflows_only_at_the_maximum() {
    assert_eq!(actual(u64::MAX, &[]), Err(Error::BoundsExceeded));
    assert!(actual(u64::MAX - 1, &[]).is_ok());
}

#[test]
fn the_digest_is_the_cpc1_inventory_field() -> TestResult {
    let digest = actual(7, &two_refs())?;
    let key = CommunityPassKeyV1::new(timeline(), generation(), 3)?;
    let commit = Commit::new(CommitInput {
        pass_key: key,
        reservation_digest: hash(1),
        sealed_result_digest: hash(2),
        selected_head_digest: hash(3),
        factual_range: None,
        dependency_commit_digest: hash(4),
        inventory_commit_digest: digest,
        evidence_not_after_micros: 1,
    })?;
    let rebuilt = encode(&Value::Array(vec![
        bytes(b"CPC1"),
        uint(1),
        bytes(&key.to_canonical_cbor()),
        bytes(hash(1).as_bytes()),
        bytes(hash(2).as_bytes()),
        bytes(hash(3).as_bytes()),
        Value::Null,
        bytes(hash(4).as_bytes()),
        bytes(expected(7, &two_refs())?.as_bytes()),
        uint(1),
    ]))?;
    assert_eq!(commit.to_canonical_cbor().as_slice(), rebuilt.as_slice());
    Ok(())
}

#[test]
fn errors_follow_identity_then_overflow_then_order() {
    let unsorted = [
        entry(Class::Export, 2, 1, true),
        entry(Class::Export, 1, 1, true),
    ];
    assert_eq!(actual(u64::MAX, &unsorted), Err(Error::BoundsExceeded));
    let zero = TimelineId::from_ulid(ulid::Ulid::from_bytes([0; 16]));
    assert_eq!(
        inventory_digest(zero, generation(), u64::MAX, &unsorted, &[]),
        Err(Error::InvalidBinding)
    );
    assert_eq!(
        inventory_digest(timeline(), generation(), u64::MAX, &unsorted, &[hash(1)]),
        Err(Error::InvalidBinding)
    );
}

/// Counts at and beyond the one-byte array header (24) and the two-byte
/// one (256). Artifact classes are the closed codes 0 to 6, so a class code
/// never leaves the one-byte form.
#[test]
fn long_ref_lists_use_wider_array_headers() -> TestResult {
    for count in [23_u16, 24, 255, 256] {
        let refs: Vec<Ref> = (0..count)
            .map(|index| {
                let mut digest = [0; 32];
                digest[..2].copy_from_slice(&index.to_be_bytes());
                Ref {
                    artifact_class: Class::Export,
                    artifact_digest: Hash::from_bytes(digest),
                    registration_address: hash(1),
                    required: true,
                }
            })
            .collect();
        assert_eq!(actual(7, &refs)?, expected(7, &refs)?);
    }
    Ok(())
}
