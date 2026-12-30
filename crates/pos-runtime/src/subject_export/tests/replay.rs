//! The records of an export that can be replayed, through their public
//! codecs. Their vectors are in the corpus of the parent module.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;
use pos_core::{KeyRegistrationV1, KeyRegistryStateV1};
use pos_crypto::key_roles::{sign_for_registered_role, verify_for_role, SigningKeyMaterial};
use pos_crypto::signing::public_key_from_verifying_key;
use pos_state::ProjectionRegistry;

use super::*;
use crate::subject_export::replay_records::{
    decode_export_claim_v2, decode_export_manifest_v2, decode_export_replay_records_v1,
    decode_export_seal_v1, encode_export_claim_v2, encode_export_manifest_v2,
    encode_export_replay_records_v1, encode_export_seal_v1, evaluate_export_manifest_v2,
    export_manifest_digest_v2, export_manifest_signature_payload_v1, export_record_digest_v1,
    export_replay_records_claim_input_v1, export_replay_records_ref_v1, ExportClaimV2,
    ExportExpectedFormV1, ExportManifestMemberV2, ExportManifestV2, ExportReplayEntryV1,
    ExportReplayRecordsV1, ExportReplayReducersV1, ExportReplayReleaseV1, ExportReplaySharedV1,
    ExportSealResultV1, ExportSealV1, ExportSkipReasonV1, ExportSkippedTimelineV1,
    ExportTrustContinuityV1, EXPORT_REPLAY_LICENCE_V1, EXPORT_REPLAY_TIME_LIMIT_V1,
    MAX_EXPORT_PLUGIN_VERSIONS_V1, MAX_EXPORT_REPLAY_MANIFEST_BYTES_V1,
    MAX_EXPORT_REPLAY_READ_BYTES_V1, MAX_EXPORT_REPLAY_RECORDS_BYTES_V1,
    MAX_EXPORT_SEALED_DATA_MEMBERS_V1, MAX_EXPORT_SEAL_BYTES_V1,
};

/// The seed of the export key of the signature vector.
const SEED: [u8; 32] = [11; 32];

const SEAL_ID: [u8; 16] = [0x52; 16];

fn sealed_claim() -> ExportClaimV2 {
    ExportClaimV2 {
        claim: claim_fixture(),
        seal_id: Some(SEAL_ID),
    }
}

fn encode_sealed(claim: &ExportClaimV2) -> Result<Vec<u8>, SubjectExportErrorV1> {
    encode_export_claim_v2(claim, &is_results_root)
}

fn decode_sealed(bytes: &[u8]) -> Result<ExportClaimV2, SubjectExportErrorV1> {
    decode_export_claim_v2(bytes, &is_results_root)
}

const fn continuity() -> ExportTrustContinuityV1 {
    ExportTrustContinuityV1 {
        previous_epoch: 3,
        previous_digest: [0x73; 32],
    }
}

fn release() -> ExportReplayReleaseV1 {
    ExportReplayReleaseV1 {
        epf1: b"epf1-bytes".to_vec(),
        tps1: b"tps1-bytes".to_vec(),
        continuity: Some(continuity()),
        evaluator_digest: [0x74; 32],
    }
}

fn plugin_versions() -> BTreeMap<String, String> {
    [("world", "0.1.0"), ("society", "1.0.0")]
        .map(|(name, version)| (name.to_owned(), version.to_owned()))
        .into()
}

const fn result_of(seed: u8, event_count: u64, hidden: bool, digest: u8) -> ExportSealResultV1 {
    ExportSealResultV1 {
        timeline_id: timeline(seed),
        event_count,
        hidden,
        result_digest: [digest; 32],
        history_digest: [digest + 1; 32],
    }
}

const fn skipped(seed: u8, reason: ExportSkipReasonV1) -> ExportSkippedTimelineV1 {
    ExportSkippedTimelineV1 {
        timeline_id: timeline(seed),
        reason,
    }
}

fn seal() -> ExportSealV1 {
    ExportSealV1::new(
        [0x5a; 32],
        release(),
        plugin_versions(),
        vec![
            result_of(0x21, 4, true, 0x31),
            result_of(0x22, 305, false, 0x33),
        ],
        vec![
            skipped(0x23, ExportSkipReasonV1::PastLimit),
            skipped(0x24, ExportSkipReasonV1::AncestorUnreadable),
        ],
    )
}

fn entry(seed: u8, count: u64, manifest: &[u8], expected: u8) -> ExportReplayEntryV1 {
    ExportReplayEntryV1 {
        timeline_id: timeline(seed),
        event_count: count,
        manifest: manifest.to_vec(),
        expected_form: ExportExpectedFormV1::Plain,
        expected: [expected; 32],
    }
}

fn replay_records() -> ExportReplayRecordsV1 {
    let committed = ExportReplayEntryV1 {
        expected_form: ExportExpectedFormV1::Commitment,
        ..entry(0x21, 4, b"record-one", 0x41)
    };
    ExportReplayRecordsV1 {
        export_id: event_id(0x51),
        shared: Some(seal().shared),
        entries: vec![committed, entry(0x22, 305, b"record-two", 0x33)],
        skipped: vec![skipped(0x23, ExportSkipReasonV1::PastLimit)],
    }
}

const fn erased_records() -> ExportReplayRecordsV1 {
    ExportReplayRecordsV1 {
        export_id: event_id(0x51),
        shared: None,
        entries: Vec::new(),
        skipped: Vec::new(),
    }
}

fn manifest_v2(
    view: ExportManifestV1,
    records: &[Option<&[u8]>],
    member: &str,
) -> ExportManifestV2 {
    let members = view
        .members
        .iter()
        .enumerate()
        .map(|(index, row)| ExportManifestMemberV2 {
            row: *row,
            record_digest: records
                .get(index)
                .copied()
                .flatten()
                .map(export_record_digest_v1),
        })
        .collect();
    ExportManifestV2 {
        export_id: view.export_id,
        principal_id: view.principal_id,
        actor_entity_id: view.actor_entity_id,
        include: view.include,
        produced_under: view.produced_under,
        members,
        replay_records: Some(content_of(member)),
    }
}

fn members_manifest() -> ExportManifestV2 {
    let records: [Option<&[u8]>; 2] = [Some(b"record-one"), Some(b"record-two")];
    manifest_v2(full_manifest(), &records, "exp1-records")
}

fn ensemble_manifest_v2() -> ExportManifestV2 {
    let records: [Option<&[u8]>; 1] = [Some(b"record-one")];
    manifest_v2(ensemble_manifest(), &records, "exp1-erased")
}

pub(super) fn check_claim(record: &Record) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_sealed(&sealed_claim())), bytes);
    assert_eq!(ok(decode_sealed(&bytes)), sealed_claim());
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
}

pub(super) fn check_seal(record: &Record) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_export_seal_v1(&seal())), bytes);
    assert_eq!(ok(decode_export_seal_v1(&bytes)), seal());
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
}

fn check_replay_records(record: &Record, records: &ExportReplayRecordsV1) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_export_replay_records_v1(records)), bytes);
    assert_eq!(&ok(decode_export_replay_records_v1(&bytes)), records);
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
    let member_ref = hex(&export_replay_records_ref_v1(records.export_id));
    assert_eq!(Some(member_ref), record.member_ref);
}

pub(super) fn check_records(record: &Record) {
    check_replay_records(record, &replay_records());
}

pub(super) fn check_erased_records(record: &Record) {
    check_replay_records(record, &erased_records());
}

fn check_manifest_v2(record: &Record, manifest: &ExportManifestV2) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_export_manifest_v2(manifest)), bytes);
    assert_eq!(&ok(decode_export_manifest_v2(&bytes)), manifest);
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
    let manifest_digest = hex(&export_manifest_digest_v2(&bytes));
    assert_eq!(Some(manifest_digest), record.manifest_digest);
    let manifest_ref = hex(&export_manifest_ref_v1(manifest.export_id));
    assert_eq!(Some(manifest_ref), record.member_ref);
}

pub(super) fn check_members_manifest(record: &Record) {
    check_manifest_v2(record, &members_manifest());
}

pub(super) fn check_ensemble_manifest(record: &Record) {
    check_manifest_v2(record, &ensemble_manifest_v2());
}

/// `BLAKE3` of the input domain and the CBOR of the three inputs.
fn input_digest(seed: u8, event_count: u64, member_digest: u8) -> [u8; 32] {
    let items = serialized(vec![
        Cbor::Bytes([seed; 16].to_vec()),
        Cbor::Integer(event_count.into()),
        Cbor::Bytes(vec![member_digest; 32]),
    ]);
    let domain = b"PiglorOS.GatewayExportReplayInput.v1\0";
    *blake3::hash(&[&domain[..], &items].concat()).as_bytes()
}

pub(super) fn check_replay_digests(digests: &Digests) {
    assert_eq!(hex(&input_digest(0x21, 4, 0x61)), digests.replay_input);
    assert_eq!(
        hex(&export_record_digest_v1(b"record-one")),
        digests.record_digest
    );
    let manifest_digest = export_manifest_digest_v2(&bytes_of("exm2-members"));
    let payload = export_manifest_signature_payload_v1(manifest_digest);
    assert_eq!(hex(payload.as_slice()), digests.manifest_signature_payload);

    let identity = KeyIdentityV1::new("piglor-gateway", KeyRoleV1::ExportManifestSigning, 1);
    let verifying_key = SigningKey::from_bytes(&SEED).verifying_key();
    let material = SigningKeyMaterial::from_seed(&SEED);
    let mut registry = KeyRegistryStateV1::new();
    ok(registry.register_key(KeyRegistrationV1::new(
        identity,
        material.material_digest(),
        Some(public_key_from_verifying_key(&verifying_key)),
    )));
    let signature = ok(sign_for_registered_role(
        &mut registry,
        &material,
        identity,
        &payload,
    ));
    assert_eq!(hex(signature.as_bytes()), digests.manifest_signature);

    let stated = ok(<[u8; 64]>::try_from(unhex(&digests.manifest_signature)));
    let verified = |payload: &CanonicalBytes, signature: [u8; 64]| {
        let signature = Signature::from_bytes(signature);
        verify_for_role(&verifying_key, identity, payload, &signature).is_ok()
    };
    assert!(verified(&payload, stated));
    let mut changed = stated;
    changed[0] ^= 1;
    assert!(!verified(&payload, changed));
    let mut other_digest = manifest_digest;
    other_digest[0] ^= 1;
    let other_payload = export_manifest_signature_payload_v1(other_digest);
    assert!(!verified(&other_payload, stated));
}

#[test]
fn every_replay_record_is_closed() {
    assert_closed(
        &bytes_of("exq2-claim"),
        MAX_EXPORT_CLAIM_BYTES_V1,
        &|bytes| decode_sealed(bytes).map(|_| ()),
    );
    assert_closed(&bytes_of("exv1-seal"), MAX_EXPORT_SEAL_BYTES_V1, &|bytes| {
        decode_export_seal_v1(bytes).map(|_| ())
    });
    for name in ["exp1-records", "exp1-erased"] {
        assert_closed(
            &bytes_of(name),
            MAX_EXPORT_REPLAY_RECORDS_BYTES_V1,
            &|bytes| decode_export_replay_records_v1(bytes).map(|_| ()),
        );
    }
    for name in ["exm2-members", "exm2-ensemble"] {
        assert_closed(&bytes_of(name), MAX_EXPORT_MANIFEST_BYTES_V1, &|bytes| {
            decode_export_manifest_v2(bytes).map(|_| ())
        });
    }
}

#[test]
fn the_replaced_claim_and_manifest_bytes_are_refused() {
    let claim = decode_sealed(&bytes_of("exq1-claim"));
    assert_eq!(claim.map(|_| ()), CORRUPT);
    let claim = decode_claim(&bytes_of("exq2-claim"));
    assert_eq!(claim.map(|_| ()), CORRUPT);
    let manifest = decode_export_manifest_v2(&bytes_of("exm1-members"));
    assert_eq!(manifest.map(|_| ()), CORRUPT);
    let manifest = decode_export_manifest_v1(&bytes_of("exm2-members"));
    assert_eq!(manifest.map(|_| ()), CORRUPT);
}

/// Each manifest row list that states the `EXP1` row anywhere but once, last.
#[test]
fn the_replay_records_row_is_single_and_last() {
    let bytes = bytes_of("exm2-members");
    let manifest: Cbor = ok(ciborium::de::from_reader(bytes.as_slice()));
    let rows = cbor_array(&cbor_array(&manifest)[8]).to_vec();
    let mut first = rows.clone();
    first.rotate_right(1);
    let mut twice = rows.clone();
    twice.extend(rows.last().cloned());
    for edited in [first, twice] {
        let edited = with_field(&bytes, 8, Cbor::Array(edited));
        let decoded = decode_export_manifest_v2(&edited);
        assert_eq!(decoded.map(|_| ()), CORRUPT);
    }
}

#[test]
fn an_unknown_skip_reason_or_disclosure_is_corrupt() {
    let bytes = bytes_of("exp1-records");
    let records: Cbor = ok(ciborium::de::from_reader(bytes.as_slice()));
    let fields = cbor_array(&records);
    let mut entries = cbor_array(&fields[4]).to_vec();
    let mut entry = cbor_array(&entries[0]).to_vec();
    entry[3] = Cbor::Integer(2.into());
    entries[0] = Cbor::Array(entry);
    let mut skips = cbor_array(&fields[5]).to_vec();
    let mut skip = cbor_array(&skips[0]).to_vec();
    skip[1] = Cbor::Integer(3.into());
    skips[0] = Cbor::Array(skip);
    for (index, value) in [(4, entries), (5, skips)] {
        let edited = with_field(&bytes, index, Cbor::Array(value));
        let decoded = decode_export_replay_records_v1(&edited);
        assert_eq!(decoded.map(|_| ()), CORRUPT);
    }
}

#[test]
fn the_offline_evaluator_reproduces_every_exm2_claim() {
    let corpus = corpus();
    for (name, fixture) in [
        ("exm2-members", members_manifest()),
        ("exm2-ensemble", ensemble_manifest_v2()),
    ] {
        let manifest: Cbor = ok(ciborium::de::from_reader(bytes_of(name).as_slice()));
        let fields = cbor_array(&manifest);
        let rows: Vec<RawRow> = cbor_array(&fields[8])
            .iter()
            .map(|value| raw_row(value, &corpus.digests))
            .collect();
        let inputs: Vec<ArtifactClaimInputV1> = rows.iter().map(|row| row.input).collect();
        let mut published: Vec<ArtifactClaimInputV1> = fixture
            .members
            .iter()
            .map(|member| export_claim_input_v1(&member.row))
            .collect();
        published.push(export_replay_records_claim_input_v1(fixture.export_id));
        assert_eq!(published, inputs);

        let evaluation = ok(ReplayClaimEvaluatorV1::evaluate(
            ErasureReplayClaimV1::Exact,
            &inputs,
        ));
        assert_eq!(
            export_claim_code_v1(evaluation.replay_claim()),
            cbor_uint(&fields[7])
        );
        let stated: Vec<(u64, u64)> = rows.iter().map(|row| (row.state, row.claim)).collect();
        let evaluated: Vec<(u64, u64)> = ok(evaluate_export_manifest_v2(&fixture))
            .members
            .iter()
            .map(|member| {
                (
                    export_state_code_v1(member.state),
                    export_claim_code_v1(member.replay_claim),
                )
            })
            .collect();
        assert_eq!(evaluated, stated);
    }
}

fn claim_of(
    timelines: u128,
    revisions: u128,
    seal_id: Option<[u8; 16]>,
) -> Result<(), SubjectExportErrorV1> {
    let claim = ExportClaimV1 {
        timelines: many_timelines(timelines),
        revisions: many_revisions(revisions),
        ..claim_fixture()
    };
    encode_sealed(&ExportClaimV2 { claim, seal_id }).map(|_| ())
}

#[test]
fn a_claim_names_a_seal_only_with_events_and_room_for_exp1() {
    let unsealed = ExportClaimV2 {
        claim: claim_fixture(),
        seal_id: None,
    };
    let bytes = ok(encode_sealed(&unsealed));
    assert_eq!(ok(decode_sealed(&bytes)), unsealed);

    assert_eq!(claim_of(1_022, 0, Some(SEAL_ID)), Ok(()));
    assert_eq!(claim_of(1_022, 1, Some(SEAL_ID)), INVALID);
    assert_eq!(claim_of(1_022, 1, None), Ok(()));

    let revisions_only = ExportClaimV1 {
        include: ExportIncludeV1 {
            events: false,
            revisions: true,
            ensemble: false,
        },
        timelines: Vec::new(),
        ..claim_fixture()
    };
    let sealed = ExportClaimV2 {
        claim: revisions_only,
        seal_id: Some(SEAL_ID),
    };
    assert_eq!(encode_sealed(&sealed).map(|_| ()), INVALID);

    let unordered = ExportClaimV2 {
        claim: ExportClaimV1 {
            produced_under_epochs: vec![nonzero(3), nonzero(1)],
            ..claim_fixture()
        },
        seal_id: None,
    };
    assert_eq!(encode_sealed(&unordered).map(|_| ()), INVALID);
}

fn seal_with(edit: impl FnOnce(&mut ExportSealV1)) -> Result<(), SubjectExportErrorV1> {
    let mut seal = seal();
    edit(&mut seal);
    encode_export_seal_v1(&seal).map(|_| ())
}

fn results(count: u128) -> Vec<ExportSealResultV1> {
    (1..=count)
        .map(|index| ExportSealResultV1 {
            timeline_id: TimelineId::from_ulid(Ulid::from(index)),
            ..result_of(0x21, 1, false, 0x31)
        })
        .collect()
}

fn plugins(count: u16) -> BTreeMap<String, String> {
    (0..count)
        .map(|index| (format!("plugin-{index:03}"), "1".to_owned()))
        .collect()
}

#[test]
fn a_seal_holds_bounded_ordered_and_disjoint_lists() {
    let first = seal_with(|seal| {
        seal.shared.continuity = None;
        seal.plugin_versions = BTreeMap::new();
    });
    assert_eq!(first, Ok(()));
    assert_eq!(seal_with(|seal| seal.shared.licence.clear()), INVALID);
    assert_eq!(
        seal_with(|seal| seal.plugin_versions = plugins(256)),
        Ok(())
    );
    assert_eq!(
        seal_with(|seal| seal.plugin_versions = plugins(257)),
        INVALID
    );
    assert_eq!(seal_with(|seal| seal.results.reverse()), INVALID);
    assert_eq!(seal_with(|seal| seal.skipped.reverse()), INVALID);
    assert_eq!(
        seal_with(|seal| seal.skipped = vec![skipped(0x22, ExportSkipReasonV1::PastLimit)]),
        INVALID
    );
    let sized = |count| {
        seal_with(|seal| {
            seal.results = results(count);
            seal.skipped.truncate(1);
        })
    };
    assert_eq!(sized(1_021), Ok(()));
    assert_eq!(sized(1_022), INVALID);
}

#[test]
fn a_seal_is_at_most_4_mib() {
    let sized = |length: usize| {
        let mut seal = seal();
        seal.shared.epf1 = vec![0; length];
        encode_export_seal_v1(&seal)
    };
    let start = 65_536;
    let base = ok(sized(start)).len();
    let largest = start + MAX_EXPORT_SEAL_BYTES_V1 - base;
    let bytes = ok(sized(largest));
    assert_eq!(bytes.len(), MAX_EXPORT_SEAL_BYTES_V1);
    assert_eq!(ok(decode_export_seal_v1(&bytes)).shared.epf1.len(), largest);
    assert_eq!(sized(largest + 1).map(|_| ()), INVALID);
}

#[test]
fn a_seal_and_its_results_are_never_shown_by_debug() {
    assert_eq!(format!("{:?}", seal()), "ExportSealV1 { .. }");
    let shown = format!("{:?}", result_of(0x21, 4, true, 0x31));
    assert!(shown.contains("event_count: 4"), "{shown}");
    assert!(!shown.contains("digest"), "{shown}");
}

fn records_with(edit: impl FnOnce(&mut ExportReplayRecordsV1)) -> Result<(), SubjectExportErrorV1> {
    let mut records = replay_records();
    edit(&mut records);
    encode_export_replay_records_v1(&records).map(|_| ())
}

#[test]
fn replay_records_without_shared_inputs_are_empty() {
    assert_eq!(records_with(|records| records.shared = None), INVALID);
    let skipped_only = records_with(|records| {
        records.shared = None;
        records.entries.clear();
    });
    assert_eq!(skipped_only, INVALID);
}

#[test]
fn replay_records_hold_bounded_ordered_and_disjoint_lists() {
    let unlicensed = records_with(|records| {
        records.shared = records.shared.take().map(|shared| ExportReplaySharedV1 {
            licence: Vec::new(),
            ..shared
        });
    });
    assert_eq!(unlicensed, INVALID);
    assert_eq!(records_with(|records| records.entries.reverse()), INVALID);
    assert_eq!(
        records_with(|records| {
            records.skipped = vec![skipped(0x22, ExportSkipReasonV1::PastLimit)];
        }),
        INVALID
    );
    let manifest = |length| records_with(|records| records.entries[0].manifest = vec![0; length]);
    assert_eq!(manifest(MAX_EXPORT_REPLAY_MANIFEST_BYTES_V1), Ok(()));
    assert_eq!(manifest(MAX_EXPORT_REPLAY_MANIFEST_BYTES_V1 + 1), INVALID);
}

#[test]
fn replay_records_are_at_most_8_mib() {
    let sized = |length: usize| {
        let mut records = replay_records();
        records.shared = records.shared.take().map(|shared| ExportReplaySharedV1 {
            epf1: vec![0; length],
            ..shared
        });
        encode_export_replay_records_v1(&records)
    };
    let start = 65_536;
    let base = ok(sized(start)).len();
    let largest = start + MAX_EXPORT_REPLAY_RECORDS_BYTES_V1 - base;
    assert_eq!(ok(sized(largest)).len(), MAX_EXPORT_REPLAY_RECORDS_BYTES_V1);
    assert_eq!(sized(largest + 1).map(|_| ()), INVALID);
}

fn manifest_v2_with(edit: impl FnOnce(&mut ExportManifestV2)) -> Result<(), SubjectExportErrorV1> {
    let mut manifest = members_manifest();
    edit(&mut manifest);
    encode_export_manifest_v2(&manifest).map(|_| ())
}

#[test]
fn only_a_timeline_with_bytes_in_a_sealed_export_has_a_record() {
    let digest = Some([0x55; 32]);
    // Members 2 and 3 are a frozen Timeline and a revision.
    for index in [2, 3] {
        let refused = manifest_v2_with(|manifest| manifest.members[index].record_digest = digest);
        assert_eq!(refused, INVALID);
    }
    let mut ensemble = ensemble_manifest_v2();
    ensemble.members[2].record_digest = digest;
    assert_eq!(encode_export_manifest_v2(&ensemble).map(|_| ()), INVALID);

    assert_eq!(
        manifest_v2_with(|manifest| manifest.replay_records = None),
        INVALID
    );
    let mut unsealed = members_manifest();
    unsealed.replay_records = None;
    for member in &mut unsealed.members {
        member.record_digest = None;
    }
    let bytes = ok(encode_export_manifest_v2(&unsealed));
    assert_eq!(ok(decode_export_manifest_v2(&bytes)), unsealed);
    assert_eq!(ok(evaluate_export_manifest_v2(&unsealed)).members.len(), 5);
}

#[test]
fn the_exp1_member_needs_events_and_is_at_most_8_mib() {
    let sized = |byte_size| {
        manifest_v2_with(|manifest| {
            manifest.replay_records = Some(ExportMemberContentV1 {
                digest: [0; 32],
                byte_size,
            });
        })
    };
    let largest = cbor::length(MAX_EXPORT_REPLAY_RECORDS_BYTES_V1);
    assert_eq!(sized(largest), Ok(()));
    assert_eq!(sized(largest + 1), INVALID);

    let without_events = manifest_v2_with(|manifest| {
        manifest.include = ExportIncludeV1 {
            events: false,
            revisions: true,
            ensemble: false,
        };
        manifest.members.drain(..3);
    });
    assert_eq!(without_events, INVALID);

    let none = manifest_v2_with(|manifest| {
        manifest.include = ExportIncludeV1 {
            events: false,
            revisions: false,
            ensemble: false,
        };
    });
    assert_eq!(none, INVALID);
}

/// `count` readable Timeline members, each with a record.
fn recorded_members(count: u128) -> Vec<ExportManifestMemberV2> {
    let content = ExportMemberContentV1 {
        digest: [0xff; 32],
        byte_size: cbor::length(MAX_EXPORT_MEMBER_BYTES_V1),
    };
    (1..=count)
        .map(|index| ExportManifestMemberV2 {
            row: row(
                ExportDataSourceV1::Timeline(TimelineId::from_ulid(Ulid::from(index))),
                SubjectExportMemberFactV1::TimelineReadable,
                Some(content),
            ),
            record_digest: Some([0xff; 32]),
        })
        .collect()
}

#[test]
fn a_sealed_manifest_keeps_one_member_row_for_exp1() {
    let sealed = |count| manifest_v2_with(|manifest| manifest.members = recorded_members(count));
    assert_eq!(sealed(1_022), Ok(()));
    assert_eq!(sealed(1_023), INVALID);
    let unsealed = manifest_v2_with(|manifest| {
        manifest.replay_records = None;
        manifest.members = recorded_members(1_023);
        for member in &mut manifest.members {
            member.record_digest = None;
        }
    });
    assert_eq!(unsealed, Ok(()));
}

/// The largest legal sealed `EXM2`, about 147 KB, stays under 256 KiB.
#[test]
fn the_largest_sealed_manifest_round_trips() {
    let profile = ok(GatewayModeProfileRefV1::try_new(
        &"a".repeat(64),
        [0xff; 32],
    ));
    let manifest = ExportManifestV2 {
        produced_under: largest_epochs()
            .into_iter()
            .map(|epoch| GatewayModeBindingRecordV1::new(profile.clone(), epoch))
            .collect(),
        members: recorded_members(1_022),
        replay_records: Some(ExportMemberContentV1 {
            digest: [0xff; 32],
            byte_size: cbor::length(MAX_EXPORT_REPLAY_RECORDS_BYTES_V1),
        }),
        ..members_manifest()
    };
    let bytes = ok(encode_export_manifest_v2(&manifest));
    assert!(bytes.len() > 140_000, "{}", bytes.len());
    assert!(
        bytes.len() <= MAX_EXPORT_MANIFEST_BYTES_V1,
        "{}",
        bytes.len()
    );
    assert_eq!(ok(decode_export_manifest_v2(&bytes)), manifest);
}

#[test]
fn the_replay_limits_have_their_values() {
    assert_eq!(
        EXPORT_REPLAY_LICENCE_V1,
        "Personal data exported at the request of its subject. No licence to others is granted."
            .as_bytes()
    );
    assert_eq!(MAX_EXPORT_REPLAY_READ_BYTES_V1, 8_388_608);
    assert_eq!(EXPORT_REPLAY_TIME_LIMIT_V1.as_millis(), 1_000);
    assert_eq!(MAX_EXPORT_SEALED_DATA_MEMBERS_V1, 1_022);
    assert_eq!(MAX_EXPORT_SEAL_BYTES_V1, 4_194_304);
    assert_eq!(MAX_EXPORT_REPLAY_RECORDS_BYTES_V1, 8_388_608);
    assert_eq!(MAX_EXPORT_REPLAY_MANIFEST_BYTES_V1, 16_384);
    assert_eq!(MAX_EXPORT_PLUGIN_VERSIONS_V1, 256);
}

#[test]
fn a_port_answers_fresh_reducers_with_their_versions() {
    let reducers = ExportReplayReducersV1 {
        projections: ProjectionRegistry::new(),
        plugin_versions: plugin_versions(),
    };
    let shown = format!("{reducers:?}");
    assert!(shown.contains("society"), "{shown}");
}

/// The records a read rebuilds; only Linux can build a `ReproManifestV1`.
#[cfg(target_os = "linux")]
mod rebuild {
    use pos_conformance::verification_execution::recorded_replay_closure_digest_v1;
    use pos_conformance::{
        budget_digest_v1, draft_execution_profile_bytes_v1, draft_trust_policy_snapshot_bytes_v1,
        ExecutionModeV1, ExecutionProfileV1, ReplayClaimV1, ReproManifestV1,
        ReproducibilityClassV1, NO_SCENARIO_ROOM_DIGEST_V1, NO_SCHEDULER_DIGEST_V1,
    };

    use super::*;
    use crate::subject_export::replay_records::{export_replay_records_v1, ExportReplayMemberV1};

    fn drafted_seal() -> ExportSealV1 {
        let release = ExportReplayReleaseV1 {
            epf1: ok(draft_execution_profile_bytes_v1("replay-v1")),
            tps1: ok(draft_trust_policy_snapshot_bytes_v1()),
            continuity: None,
            evaluator_digest: [0x74; 32],
        };
        ExportSealV1::new(
            [0x5a; 32],
            release,
            plugin_versions(),
            vec![
                result_of(0x21, 4, false, 0x31),
                result_of(0x22, 0, true, 0x33),
                result_of(0x23, 7, false, 0x35),
            ],
            vec![
                skipped(0x24, ExportSkipReasonV1::PastLimit),
                skipped(0x25, ExportSkipReasonV1::AncestorUnreadable),
            ],
        )
    }

    const fn member(seed: u8, digest: u8, fork_seq: Option<u64>) -> ExportReplayMemberV1 {
        ExportReplayMemberV1 {
            timeline_id: timeline(seed),
            member_digest: [digest; 32],
            fork_seq,
        }
    }

    fn record_of(manifest: &ReproManifestV1) -> Vec<u8> {
        ok(pos_crypto::canonical::encode(manifest))
            .as_slice()
            .to_vec()
    }

    #[test]
    fn each_record_is_built_from_the_seal_and_its_member() {
        let seal = drafted_seal();
        let members = [
            member(0x21, 0x61, None),
            member(0x22, 0x62, Some(3)),
            member(0x24, 0x64, None),
        ];
        let export_id = event_id(0x51);
        let records = ok(export_replay_records_v1(export_id, Some(&seal), &members));

        let profile = ok(ExecutionProfileV1::from_canonical_cbor(&seal.shared.epf1));
        let root = ReproManifestV1 {
            format_version: 1,
            input_digest: input_digest(0x21, 4, 0x61),
            execution_mode: ExecutionModeV1::Replay,
            fork_cut_seq: None,
            seed: 0,
            resource_limit: 4,
            network_enabled: false,
            reproducibility_class: ReproducibilityClassV1::RecordedReplay,
            execution_profile: profile.profile_id.clone(),
            execution_profile_digest: profile.profile_digest,
            trust_policy_snapshot_digest: *blake3::hash(&seal.shared.tps1).as_bytes(),
            artifact_closure_digest: recorded_replay_closure_digest_v1(
                [0x61; 32],
                EXPORT_REPLAY_LICENCE_V1,
            ),
            evaluator_digest: [0x74; 32],
            replay_claim: ReplayClaimV1::Exact,
            plugin_versions: plugin_versions(),
            scenario_room_digest: NO_SCENARIO_ROOM_DIGEST_V1,
            scheduler_digest: NO_SCHEDULER_DIGEST_V1,
            budget_digest: budget_digest_v1(&profile),
        };
        let hidden_fork = ReproManifestV1 {
            input_digest: input_digest(0x22, 0, 0x62),
            fork_cut_seq: Some(3),
            resource_limit: 1,
            artifact_closure_digest: recorded_replay_closure_digest_v1(
                [0x62; 32],
                EXPORT_REPLAY_LICENCE_V1,
            ),
            replay_claim: ReplayClaimV1::ExactAuthoritativeWithRedactedViews,
            ..root.clone()
        };
        let mut commitment = blake3::Hasher::new_keyed(&seal.secret);
        commitment.update(b"PiglorOS.GatewayExportResultCommitment.v1\0");
        commitment.update(&[0x51; 16]);
        commitment.update(&[0x22; 16]);
        commitment.update(&0_u64.to_be_bytes());
        commitment.update(&[0x33; 32]);
        let expected = ExportReplayRecordsV1 {
            export_id,
            shared: Some(seal.shared),
            entries: vec![
                entry(0x21, 4, &record_of(&root), 0x31),
                ExportReplayEntryV1 {
                    expected_form: ExportExpectedFormV1::Commitment,
                    expected: *commitment.finalize().as_bytes(),
                    ..entry(0x22, 0, &record_of(&hidden_fork), 0)
                },
            ],
            skipped: vec![skipped(0x24, ExportSkipReasonV1::PastLimit)],
        };
        assert_eq!(records, expected);
        let bytes = ok(encode_export_replay_records_v1(&records));
        assert_eq!(ok(decode_export_replay_records_v1(&bytes)), records);
    }

    #[test]
    fn an_erased_seal_leaves_no_input_entry_or_skipped_timeline() {
        let members = [member(0x21, 0x61, None)];
        let records = export_replay_records_v1(event_id(0x51), None, &members);
        assert_eq!(ok(records), erased_records());
    }

    #[test]
    fn a_seal_whose_profile_does_not_decode_is_corrupt() {
        let records = export_replay_records_v1(event_id(0x51), Some(&seal()), &[]);
        assert_eq!(records.map(|_| ()), CORRUPT);
    }

    #[test]
    fn a_seal_of_another_profile_is_corrupt() {
        let mut seal = drafted_seal();
        seal.shared.epf1 = ok(draft_execution_profile_bytes_v1("deterministic-local-v1"));
        let records = export_replay_records_v1(event_id(0x51), Some(&seal), &[]);
        assert_eq!(records.map(|_| ()), CORRUPT);
    }
}
