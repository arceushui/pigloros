//! The ADR-142 S1 records, digests and member-state mapping.
//!
//! Every byte and digest expectation comes from `export_v2_vectors.json`,
//! which an independent pure-Python encoder (a pure-Python BLAKE3 and a
//! hand-written deterministic CBOR encoder) produced; the offline-evaluator
//! test reads the manifest with `ciborium`, not with the decoder under test.

use ciborium::value::Value as Cbor;
use pos_core::{
    CanonicalBytes, ErasureErrorV1, EventOriginV1, GatewayRevisionRecordV1,
    GatewayRevisionTombstoneV1, Hash, SchemaVersion, Seq, Signature, WallTime,
};
use serde::Deserialize;

use super::replay_records::{
    decode_export_claim_v3, decode_export_manifest_v3, encode_export_claim_v3,
    encode_export_manifest_v3, evaluate_export_manifest_v3, export_manifest_digest_v3,
    ExportManifestMemberV3, ExportManifestV3,
};
use super::*;

mod replay;
mod series;

/// The frozen corpus of every ADR-142 record and digest domain (P16).
const CORPUS: &str = include_str!("export_v2_vectors.json");
const PRINCIPAL: [u8; 16] = [0x01; 16];
const PROFILE: &str = "deterministic-local-v1";
const KEY: &str = "export-key-0001";
const BOTH: ExportIncludeV1 = ExportIncludeV1 {
    events: true,
    revisions: true,
    ensemble: false,
};
const ALL: ExportIncludeV1 = ExportIncludeV1 {
    events: true,
    revisions: true,
    ensemble: true,
};
/// The results root of the corpus actor.
const RESULTS_ROOT: TimelineId = timeline(0x30);
const INVALID: Result<(), SubjectExportErrorV1> = Err(SubjectExportErrorV1::Invalid);
const CORRUPT: Result<(), SubjectExportErrorV1> = Err(SubjectExportErrorV1::Corrupt);

/// One corpus vector's name and the check of its record.
type Check = (&'static str, fn(&Record));

/// The corpus checks, in corpus order.
const CHECKS: [Check; 21] = [
    ("exq3-claim", check_claim),
    ("exe3-root", check_root),
    ("exe3-root-part2", check_root_part2),
    ("exe3-fork", check_fork),
    ("exe3-foreign-descendant", check_descendant),
    ("exr1-present", check_present),
    ("exr1-erased", check_erased),
    ("exm3-members", check_full_manifest),
    ("exm3-empty", check_empty_manifest),
    ("exq3-ensemble", check_ensemble_claim),
    ("exc2-root", check_ensemble_member),
    ("exc2-root-part2", check_ensemble_member_part2),
    ("exm3-ensemble", check_ensemble_manifest),
    ("exq3-sealed-claim", replay::check_claim),
    ("exv1-seal", replay::check_seal),
    ("exp1-records", replay::check_records),
    ("exp1-erased", replay::check_erased_records),
    ("exm3-sealed-members", replay::check_members_manifest),
    ("exm3-sealed-ensemble", replay::check_ensemble_manifest),
    ("exq3-volume2-claim", series::check_volume2_claim),
    ("exm3-volume2", series::check_volume2_manifest),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    #[serde(rename = "corpus")]
    identifier: String,
    idempotency_key: String,
    records: Vec<Record>,
    digests: Digests,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    name: String,
    #[serde(rename = "record")]
    kind: String,
    bytes: String,
    digest: String,
    #[serde(default, rename = "ref")]
    member_ref: Option<String>,
    #[serde(default)]
    manifest_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Digests {
    cut: String,
    cut_volume2: String,
    request_digest_continued: String,
    successor_correlation: String,
    timeline_digest: String,
    provenance: String,
    claim_key: String,
    claim_entity: String,
    request_digest_events_revisions: String,
    request_digest_events: String,
    owner_repro_manifest: String,
    owner_events: String,
    owner_revisions: String,
    idempotency_key_digest: String,
    request_digest_ensemble: String,
    owner_ensemble: String,
    record_digest: String,
    replay_input: String,
    manifest_signature_payload: String,
    manifest_signature: String,
}

/// One row of the manifest, read with `ciborium` alone.
struct RawRow {
    input: ArtifactClaimInputV1,
    state: u64,
    claim: u64,
}

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
}

fn corpus() -> Corpus {
    ok(serde_json::from_str(CORPUS))
}

fn record(name: &str) -> Record {
    let found = corpus()
        .records
        .into_iter()
        .find(|record| record.name == name);
    ok(found.ok_or("the corpus lacks a vector"))
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| ok(u8::from_str_radix(&text[index..index + 2], 16)))
        .collect()
}

fn bytes_of(name: &str) -> Vec<u8> {
    unhex(&record(name).bytes)
}

const fn id(seed: u8) -> Ulid {
    Ulid::from_bytes([seed; 16])
}

const fn entity(seed: u8) -> EntityId {
    EntityId::from_ulid(id(seed))
}

const fn timeline(seed: u8) -> TimelineId {
    TimelineId::from_ulid(id(seed))
}

const fn event_id(seed: u8) -> EventId {
    EventId::from_ulid(id(seed))
}

const fn actor() -> EntityId {
    entity(0x0a)
}

const fn other() -> EntityId {
    entity(0x0b)
}

fn nonzero(value: u64) -> NonZeroU64 {
    ok(NonZeroU64::new(value).ok_or("zero"))
}

fn preference() -> GatewayRevisionKeyV1 {
    GatewayRevisionKeyV1::new(GatewayRevisionKindV1::Preference, [0x61; 16], nonzero(1))
}

fn option_spec() -> GatewayRevisionKeyV1 {
    GatewayRevisionKeyV1::new(GatewayRevisionKindV1::OptionSpec, [0x62; 16], nonzero(2))
}

fn mode(digest: u8, epoch: u64) -> GatewayModeBindingRecordV1 {
    let profile = ok(GatewayModeProfileRefV1::try_new(PROFILE, [digest; 32]));
    GatewayModeBindingRecordV1::new(profile, nonzero(epoch))
}

fn pinned(
    seed: u8,
    local_head: u64,
    available_at_creation: bool,
    later_parts: &[u64],
) -> ExportClaimTimelineV1 {
    ExportClaimTimelineV1 {
        timeline_id: timeline(seed),
        local_head,
        available_at_creation,
        later_parts: later_parts.to_vec(),
    }
}

fn claim_fixture() -> ExportClaimV3 {
    ExportClaimV3 {
        principal_id: PRINCIPAL,
        actor_entity_id: actor(),
        include: BOTH,
        consent_ref: event_id(0x41),
        consent_digest: [0x71; 32],
        mode_profile_digest: [0x72; 32],
        produced_under_epochs: vec![nonzero(1), nonzero(3)],
        timelines: vec![
            pinned(0x21, 4, true, &[3]),
            pinned(0x22, 1, true, &[]),
            pinned(0x23, 2, false, &[]),
        ],
        revisions: vec![
            ExportClaimRevisionV1 {
                key: preference(),
                available_at_creation: true,
            },
            ExportClaimRevisionV1 {
                key: option_spec(),
                available_at_creation: false,
            },
        ],
        seal_id: None,
        series: ExportSeriesV1::first_volume(None),
    }
}

fn is_results_root(_actor: EntityId, timeline: TimelineId) -> bool {
    timeline == RESULTS_ROOT
}

fn encode_claim(claim: &ExportClaimV3) -> Result<Vec<u8>, SubjectExportErrorV1> {
    encode_export_claim_v3(claim, &is_results_root)
}

fn decode_claim(bytes: &[u8]) -> Result<ExportClaimV3, SubjectExportErrorV1> {
    decode_export_claim_v3(bytes, &is_results_root)
}

/// The claim fixture with the results root pinned and every class included.
fn ensemble_claim() -> ExportClaimV3 {
    let mut claim = claim_fixture();
    claim.include = ALL;
    claim.timelines.push(pinned(0x30, 4, true, &[3]));
    claim
}

fn disclosed(seed: u8, kind: &str, record: &[u8]) -> ExportDisclosedEventV1 {
    ExportDisclosedEventV1 {
        event_id: event_id(seed),
        entity: other(),
        event_type: Kind::new(kind),
        record: record.to_vec(),
        causation_id: None,
        correlation_id: None,
    }
}

fn ensemble_member() -> ExportEnsembleMemberV1 {
    let request = disclosed(
        0x3a,
        "gateway.counterfactual.request-content.v1",
        b"disclosed request",
    );
    let result = ExportDisclosedEventV1 {
        causation_id: Some(event_id(0x3a)),
        correlation_id: Some(CorrelationId::from_ulid(id(0x92))),
        ..disclosed(0x3b, "gateway.counterfactual.result.v1", &[0xc1, 0x02])
    };
    ExportEnsembleMemberV1 {
        timeline_id: RESULTS_ROOT,
        local_head: 4,
        first_local_seq: 1,
        rows: vec![
            ExportEnsembleRowV1::Disclosed(Box::new(request)),
            ExportEnsembleRowV1::Disclosed(Box::new(result)),
        ],
    }
}

fn ensemble_member_part2() -> ExportEnsembleMemberV1 {
    ExportEnsembleMemberV1 {
        first_local_seq: 3,
        rows: vec![
            ExportEnsembleRowV1::Withheld(ExportEnsembleWithheldV1::SubjectControlledType),
            ExportEnsembleRowV1::Withheld(ExportEnsembleWithheldV1::NotExported),
        ],
        ..ensemble_member()
    }
}

fn ensemble_manifest() -> ExportManifestV3 {
    use SubjectExportMemberFactV1 as Fact;
    ExportManifestV3 {
        include: ALL,
        produced_under: vec![mode(0x76, 1)],
        members: vec![
            member(
                ExportDataSourceV1::Timeline(timeline(0x21), 1),
                Fact::TimelineReadable,
                Some(content_of("exe3-root")),
            ),
            member(
                ExportDataSourceV1::Timeline(timeline(0x21), 3),
                Fact::TimelineWithheld,
                Some(content_of("exe3-root-part2")),
            ),
            member(
                ExportDataSourceV1::Revision(preference()),
                Fact::RevisionPresent,
                Some(content_of("exr1-present")),
            ),
            member(
                ExportDataSourceV1::Ensemble(RESULTS_ROOT, 1),
                Fact::TimelineReadable,
                Some(content_of("exc2-root")),
            ),
            member(
                ExportDataSourceV1::Ensemble(RESULTS_ROOT, 3),
                Fact::TimelineWithheld,
                Some(content_of("exc2-root-part2")),
            ),
        ],
        ..full_manifest()
    }
}

fn check_ensemble_claim(record: &Record) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_claim(&ensemble_claim())), bytes);
    assert_eq!(ok(decode_claim(&bytes)), ensemble_claim());
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
}

fn check_ensemble_part(record: &Record, part: &ExportEnsembleMemberV1) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_export_ensemble_member_v1(part, actor())), bytes);
    assert_eq!(&ok(decode_export_ensemble_member_v1(&bytes, actor())), part);
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
    let source = ExportDataSourceV1::Ensemble(part.timeline_id, part.first_local_seq);
    assert_eq!(Some(hex(&export_member_ref_v1(source))), record.member_ref);
}

fn check_ensemble_member(record: &Record) {
    check_ensemble_part(record, &ensemble_member());
}

fn check_ensemble_member_part2(record: &Record) {
    check_ensemble_part(record, &ensemble_member_part2());
}

fn check_ensemble_manifest(record: &Record) {
    check_manifest(record, &ensemble_manifest());
}

fn kept(seed: u8, kind: &str, payload: &[u8], hash: u8) -> ExportKeptEventV1 {
    ExportKeptEventV1 {
        event_id: event_id(seed),
        entity: actor(),
        event_type: Kind::new(kind),
        payload: payload.to_vec(),
        payload_hash: [hash; 32],
        causation_id: None,
        correlation_id: None,
        signed: None,
    }
}

fn signed_context() -> ExportSignedContextV1 {
    ExportSignedContextV1 {
        signature: [0x99; 64],
        identity: KeyIdentityV1::from_parts(
            ok(OwnerIdV1::new("owner-a")),
            KeyRoleV1::TimelineIntegritySigning,
            70_000,
        ),
        origin_timeline_id: timeline(0x21),
        origin_logical_seq: 2,
        wall_time_micros: 1_700_000_000_000_000,
    }
}

fn root_member() -> ExportEventsMemberV1 {
    let first = ExportKeptEventV1 {
        correlation_id: Some(CorrelationId::from_ulid(id(0x91))),
        ..kept(0x31, "note.created", b"hello", 0x81)
    };
    let second = ExportKeptEventV1 {
        causation_id: Some(event_id(0x31)),
        signed: Some(signed_context()),
        ..kept(0x32, "note.signed", &[1, 2], 0x82)
    };
    ExportEventsMemberV1 {
        timeline_id: timeline(0x21),
        actor_owned: true,
        fork: None,
        local_head: 4,
        first_local_seq: 1,
        rows: vec![
            ExportEventRowV1::Kept(Box::new(first)),
            ExportEventRowV1::Kept(Box::new(second)),
        ],
    }
}

fn root_member_part2() -> ExportEventsMemberV1 {
    ExportEventsMemberV1 {
        first_local_seq: 3,
        rows: vec![
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::SubjectControlledType),
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::OtherEntity),
        ],
        ..root_member()
    }
}

fn fork_member() -> ExportEventsMemberV1 {
    ExportEventsMemberV1 {
        timeline_id: timeline(0x22),
        actor_owned: true,
        fork: Some(ExportForkPointV1 {
            parent: timeline(0x21),
            fork_seq: 300,
        }),
        local_head: 1,
        first_local_seq: 1,
        rows: vec![ExportEventRowV1::Kept(Box::new(kept(
            0x35,
            "note.forked",
            b"",
            0x83,
        )))],
    }
}

fn descendant_member() -> ExportEventsMemberV1 {
    ExportEventsMemberV1 {
        timeline_id: timeline(0x23),
        actor_owned: false,
        fork: Some(ExportForkPointV1 {
            parent: timeline(0x22),
            fork_seq: 1,
        }),
        local_head: 2,
        first_local_seq: 1,
        rows: vec![
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::OtherEntity),
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::SubjectControlledType),
        ],
    }
}

fn present_revision() -> ExportRevisionMemberV1 {
    ExportRevisionMemberV1 {
        key: preference(),
        subject: actor(),
        present: Some(ExportRevisionContentV1 {
            digest: [0xa5; 32],
            content: Zeroizing::new(br#"{"w":1}"#.to_vec()),
            mode: mode(0x72, 3),
        }),
    }
}

fn erased_revision_member() -> ExportRevisionMemberV1 {
    ExportRevisionMemberV1 {
        key: option_spec(),
        subject: actor(),
        present: None,
    }
}

/// The served content of the corpus member `name`.
fn content_of(name: &str) -> ExportMemberContentV1 {
    let record = record(name);
    ExportMemberContentV1 {
        digest: ok(<[u8; 32]>::try_from(unhex(&record.digest))),
        byte_size: cbor::length(record.bytes.len() / 2),
    }
}

const fn row(
    source: ExportDataSourceV1,
    fact: SubjectExportMemberFactV1,
    content: Option<ExportMemberContentV1>,
) -> ExportManifestRowV1 {
    ExportManifestRowV1 {
        source,
        fact,
        content,
    }
}

/// A manifest row without a replay record.
const fn member(
    source: ExportDataSourceV1,
    fact: SubjectExportMemberFactV1,
    content: Option<ExportMemberContentV1>,
) -> ExportManifestMemberV3 {
    ExportManifestMemberV3 {
        row: row(source, fact, content),
        record_digest: None,
    }
}

/// The series field of the manifest of the only volume `0x51`.
const fn only_volume() -> ExportSeriesV1 {
    ExportSeriesV1 {
        series_id: Some(event_id(0x51)),
        ..ExportSeriesV1::first_volume(None)
    }
}

fn full_manifest() -> ExportManifestV3 {
    use SubjectExportMemberFactV1 as Fact;
    ExportManifestV3 {
        export_id: event_id(0x51),
        principal_id: PRINCIPAL,
        actor_entity_id: actor(),
        include: BOTH,
        produced_under: vec![mode(0x76, 1), mode(0x72, 3)],
        series: only_volume(),
        members: vec![
            member(
                ExportDataSourceV1::Timeline(timeline(0x21), 1),
                Fact::TimelineReadable,
                Some(content_of("exe3-root")),
            ),
            member(
                ExportDataSourceV1::Timeline(timeline(0x21), 3),
                Fact::TimelineWithheld,
                Some(content_of("exe3-root-part2")),
            ),
            member(
                ExportDataSourceV1::Timeline(timeline(0x22), 1),
                Fact::TimelineReadable,
                Some(content_of("exe3-fork")),
            ),
            member(
                ExportDataSourceV1::Timeline(timeline(0x23), 1),
                Fact::TimelineFrozen,
                None,
            ),
            member(
                ExportDataSourceV1::Revision(preference()),
                Fact::RevisionPresent,
                Some(content_of("exr1-present")),
            ),
            member(
                ExportDataSourceV1::Revision(option_spec()),
                Fact::RevisionErased,
                Some(content_of("exr1-erased")),
            ),
        ],
        replay_records: None,
    }
}

const fn empty_manifest() -> ExportManifestV3 {
    ExportManifestV3 {
        export_id: event_id(0x51),
        principal_id: PRINCIPAL,
        actor_entity_id: actor(),
        include: ExportIncludeV1 {
            events: false,
            revisions: true,
            ensemble: false,
        },
        produced_under: Vec::new(),
        series: only_volume(),
        members: Vec::new(),
        replay_records: None,
    }
}

fn check_claim(record: &Record) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_claim(&claim_fixture())), bytes);
    assert_eq!(ok(decode_claim(&bytes)), claim_fixture());
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
}

fn check_events(record: &Record, member: &ExportEventsMemberV1) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_export_events_member_v1(member, actor())), bytes);
    assert_eq!(&ok(decode_export_events_member_v1(&bytes, actor())), member);
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
    let source = ExportDataSourceV1::Timeline(member.timeline_id, member.first_local_seq);
    assert_eq!(Some(hex(&export_member_ref_v1(source))), record.member_ref);
}

fn check_root(record: &Record) {
    check_events(record, &root_member());
}

fn check_root_part2(record: &Record) {
    check_events(record, &root_member_part2());
}

fn check_fork(record: &Record) {
    check_events(record, &fork_member());
}

fn check_descendant(record: &Record) {
    check_events(record, &descendant_member());
}

fn check_revision(record: &Record, member: &ExportRevisionMemberV1) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_export_revision_member_v1(member, actor())), bytes);
    assert_eq!(
        &ok(decode_export_revision_member_v1(&bytes, actor())),
        member
    );
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
    let source = ExportDataSourceV1::Revision(member.key);
    assert_eq!(Some(hex(&export_member_ref_v1(source))), record.member_ref);
}

fn check_present(record: &Record) {
    check_revision(record, &present_revision());
}

fn check_erased(record: &Record) {
    check_revision(record, &erased_revision_member());
}

fn check_manifest(record: &Record, manifest: &ExportManifestV3) {
    let bytes = unhex(&record.bytes);
    assert_eq!(ok(encode_export_manifest_v3(manifest)), bytes);
    assert_eq!(&ok(decode_export_manifest_v3(&bytes)), manifest);
    assert_eq!(hex(&export_member_digest_v1(&bytes)), record.digest);
    let manifest_digest = hex(&export_manifest_digest_v3(&bytes));
    assert_eq!(Some(manifest_digest), record.manifest_digest);
    let manifest_ref = hex(&export_manifest_ref_v1(manifest.export_id));
    assert_eq!(Some(manifest_ref), record.member_ref);
}

fn check_full_manifest(record: &Record) {
    check_manifest(record, &full_manifest());
}

fn check_empty_manifest(record: &Record) {
    check_manifest(record, &empty_manifest());
}

fn check_owner_references(digests: &Digests) {
    let owner = |class| hex(&export_owner_ref_v1(class));
    assert_eq!(
        owner(SubjectExportClassV1::ReproManifest),
        digests.owner_repro_manifest
    );
    assert_eq!(owner(SubjectExportClassV1::Events), digests.owner_events);
    assert_eq!(
        owner(SubjectExportClassV1::Revisions),
        digests.owner_revisions
    );
    assert_eq!(
        owner(SubjectExportClassV1::Ensemble),
        digests.owner_ensemble
    );
}

fn check_request_digests(digests: &Digests) {
    let key = subject_export_claim_key_v1(PRINCIPAL, actor(), KEY);
    assert_eq!(hex(&key), digests.claim_key);
    assert_eq!(
        export_claim_entity_v1(&key).to_string(),
        digests.claim_entity
    );
    assert_eq!(
        hex(&subject_export_request_digest_v1(BOTH, None)),
        digests.request_digest_events_revisions
    );
    assert_eq!(
        hex(&subject_export_request_digest_v1(
            BOTH,
            Some(event_id(0x51))
        )),
        digests.request_digest_continued
    );
    assert_eq!(
        export_successor_correlation_v1(event_id(0x51)).to_string(),
        digests.successor_correlation
    );
    let events = ExportIncludeV1 {
        events: true,
        revisions: false,
        ensemble: false,
    };
    assert_eq!(
        hex(&subject_export_request_digest_v1(events, None)),
        digests.request_digest_events
    );
    assert_eq!(
        hex(&export_idempotency_key_digest_v1(KEY)),
        digests.idempotency_key_digest
    );
}

fn check_ensemble_request_digest(digests: &Digests) {
    let ensemble = ExportIncludeV1 {
        events: false,
        revisions: false,
        ensemble: true,
    };
    assert_eq!(
        hex(&subject_export_request_digest_v1(ensemble, None)),
        digests.request_digest_ensemble
    );
}

fn check_receipt_digests(digests: &Digests) {
    assert_eq!(hex(&export_cut_digest_v1(&claim_fixture())), digests.cut);
    assert_eq!(
        hex(&export_cut_digest_v1(&series::volume2_claim())),
        digests.cut_volume2
    );
    let part_digests = [
        export_member_digest_v1(&bytes_of("exe3-root")),
        export_member_digest_v1(&bytes_of("exe3-root-part2")),
    ];
    assert_eq!(
        hex(&export_timeline_digest_v1(&part_digests)),
        digests.timeline_digest
    );
    let claim = bytes_of("exq3-claim");
    let manifest_digest = export_manifest_digest_v3(&bytes_of("exm3-members"));
    let binding = mode(0x72, 3);
    let input = ExportProvenanceInputV1 {
        principal_id: PRINCIPAL,
        actor_entity_id: actor(),
        export_id: event_id(0x51),
        claim_payload: &claim,
        manifest_digest,
        mode: &binding,
    };
    assert_eq!(
        hex(&subject_export_provenance_digest_v1(&input)),
        digests.provenance
    );
}

#[test]
fn subject_export_v2_vectors_are_frozen() {
    let corpus = corpus();
    assert_eq!(corpus.identifier, "pigloros.subject-export.v2");
    assert_eq!(corpus.idempotency_key, KEY);
    let names: Vec<&str> = corpus
        .records
        .iter()
        .map(|record| record.name.as_str())
        .collect();
    assert_eq!(names, CHECKS.map(|(name, _)| name));
    for (record, (_, check)) in corpus.records.iter().zip(CHECKS) {
        assert_eq!(&unhex(&record.bytes)[2..6], record.kind.as_bytes());
        check(record);
    }
    check_owner_references(&corpus.digests);
    check_request_digests(&corpus.digests);
    check_ensemble_request_digest(&corpus.digests);
    check_receipt_digests(&corpus.digests);
    replay::check_replay_digests(&corpus.digests);
}

/// The ADR-142 P13 class, state and claim codes, as literal pairs.
#[test]
fn the_member_codes_follow_adr_142_p13() {
    use ArtifactRedactionStateV1 as State;
    use ErasureReplayClaimV1 as Claim;
    use SubjectExportClassV1 as Class;
    let classes = [
        (Class::ReproManifest, 0_u64),
        (Class::Events, 1),
        (Class::Revisions, 2),
        (Class::Ensemble, 6),
    ];
    assert_eq!(
        classes.map(|(class, _)| export_class_code_v1(class)),
        classes.map(|(_, code)| code)
    );
    let states = [
        (State::None, 0_u64),
        (State::RedactedViews, 1),
        (State::StructuralOnly, 2),
        (State::EvidenceMissing, 3),
    ];
    assert_eq!(
        states.map(|(state, _)| export_state_code_v1(state)),
        states.map(|(_, code)| code)
    );
    let claims = [
        (Claim::Exact, 0_u64),
        (Claim::ExactAuthoritativeWithRedactedViews, 1),
        (Claim::StructuralOnly, 2),
        (Claim::UnverifiableArtifactsMissing, 3),
        (Claim::IncompatibleProfile, 4),
    ];
    assert_eq!(
        claims.map(|(claim, _)| export_claim_code_v1(claim)),
        claims.map(|(_, code)| code)
    );
    assert_eq!(
        EXPORT_CLASSES_V1.map(export_class_name_v1),
        ["repro-manifest", "events", "revisions", "ensemble"]
    );
}

/// The evaluator-row tables, in `pos-core` declaration order (ADR-142 P13).
#[test]
fn the_evaluator_tables_follow_pos_core_declaration_order() {
    use ArtifactStateV1 as State;
    use ErasureArtifactClassV1 as Artifact;
    assert_eq!(
        EXPORT_ARTIFACT_CLASSES_V1,
        [
            Artifact::TimelineReplay,
            Artifact::ReproManifest,
            Artifact::CausalTrace,
            Artifact::CalibrationReport,
            Artifact::Export,
            Artifact::ForkOrSnapshot,
            Artifact::ConformanceReport,
        ]
    );
    assert_eq!(
        EXPORT_TRANSITION_RULES_V1,
        [
            ArtifactTransitionRuleV1::PreserveExact,
            ArtifactTransitionRuleV1::RedactViews,
            ArtifactTransitionRuleV1::RetainStructure,
            ArtifactTransitionRuleV1::Remove,
        ]
    );
    assert_eq!(
        EXPORT_ARTIFACT_STATES_V1,
        [
            State::Retained,
            State::TransitionApplied,
            State::MissingParentCut,
            State::MissingFrozenInput,
            State::MissingKey,
            State::MissingSchema,
            State::MissingPlugin,
            State::MissingModel,
            State::MissingRuntime,
            State::MissingRequiredOutput,
            State::Erased,
            State::Invalidated,
        ]
    );
    assert_eq!(
        EXPORT_OPTIONALITIES_V1,
        [
            ArtifactOptionalityV1::Required,
            ArtifactOptionalityV1::Optional
        ]
    );
}

#[test]
fn every_member_fact_has_its_fixed_p17_registration() {
    let timeline = |state| ExportEvaluatorRowV1 {
        artifact_class: ErasureArtifactClassV1::TimelineReplay,
        data_class: ArtifactDataClassV1::PrivateSubjectData,
        transition_rule: ArtifactTransitionRuleV1::RedactViews,
        current_claim: ErasureReplayClaimV1::Exact,
        state,
    };
    let revision = |state| ExportEvaluatorRowV1 {
        artifact_class: ErasureArtifactClassV1::Export,
        transition_rule: ArtifactTransitionRuleV1::RetainStructure,
        ..timeline(state)
    };
    assert_eq!(
        EXPORT_MEMBER_FACTS_V1.map(export_member_state_v1),
        [
            timeline(ArtifactStateV1::Retained),
            timeline(ArtifactStateV1::TransitionApplied),
            timeline(ArtifactStateV1::Invalidated),
            timeline(ArtifactStateV1::MissingRequiredOutput),
            revision(ArtifactStateV1::Retained),
            revision(ArtifactStateV1::TransitionApplied),
        ]
    );
}

#[test]
fn every_member_fact_has_its_p17_state_and_claim() {
    let evaluated = |state, replay_claim| ExportMemberEvaluationV1 {
        state,
        replay_claim,
    };
    let evaluation = ok(evaluate_export_manifest_v3(&full_manifest()));
    assert_eq!(
        evaluation.members,
        [
            evaluated(ArtifactRedactionStateV1::None, ErasureReplayClaimV1::Exact),
            evaluated(
                ArtifactRedactionStateV1::RedactedViews,
                ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews
            ),
            evaluated(ArtifactRedactionStateV1::None, ErasureReplayClaimV1::Exact),
            evaluated(
                ArtifactRedactionStateV1::EvidenceMissing,
                ErasureReplayClaimV1::UnverifiableArtifactsMissing
            ),
            evaluated(ArtifactRedactionStateV1::None, ErasureReplayClaimV1::Exact),
            evaluated(
                ArtifactRedactionStateV1::StructuralOnly,
                ErasureReplayClaimV1::StructuralOnly
            ),
        ]
    );
    assert_eq!(
        evaluation.replay_claim,
        ErasureReplayClaimV1::UnverifiableArtifactsMissing
    );
}

fn cbor_array(value: &Cbor) -> &[Cbor] {
    ok(value.as_array().map(Vec::as_slice).ok_or("not an array"))
}

fn cbor_uint(value: &Cbor) -> u64 {
    ok(u64::try_from(ok(value
        .as_integer()
        .ok_or("not an integer"))))
}

fn cbor_index(value: &Cbor) -> usize {
    ok(usize::try_from(cbor_uint(value)))
}

fn cbor_digest(value: &Cbor) -> [u8; 32] {
    ok(<[u8; 32]>::try_from(
        ok(value.as_bytes().ok_or("not bytes")).as_slice(),
    ))
}

fn unhex32(text: &str) -> ErasureReferenceV1 {
    ErasureReferenceV1::from_digest(ok(<[u8; 32]>::try_from(unhex(text))))
}

/// Rebuild one row's evaluator input from the manifest bytes and the
/// corpus owner references alone.
fn raw_row(value: &Cbor, digests: &Digests) -> RawRow {
    let fields = cbor_array(value);
    let evaluator = cbor_array(&fields[8]);
    let owner = match cbor_uint(&fields[0]) {
        0 => &digests.owner_repro_manifest,
        1 => &digests.owner_events,
        2 => &digests.owner_revisions,
        _ => &digests.owner_ensemble,
    };
    let registration = RegisteredArtifactV1::new(
        EXPORT_ARTIFACT_CLASSES_V1[cbor_index(&evaluator[0])],
        ErasureReferenceV1::from_digest(cbor_digest(&fields[2])),
        ok(ArtifactDataClassV1::from_code(cbor_uint(&evaluator[1]))),
        None,
        unhex32(owner),
        EXPORT_OPTIONALITIES_V1[cbor_index(&fields[5])],
        EXPORT_TRANSITION_RULES_V1[cbor_index(&evaluator[2])],
    );
    RawRow {
        input: ArtifactClaimInputV1 {
            registration,
            current_claim: EXPORT_REPLAY_CLAIMS_V1[cbor_index(&evaluator[3])],
            state: EXPORT_ARTIFACT_STATES_V1[cbor_index(&evaluator[4])],
        },
        state: cbor_uint(&fields[3]),
        claim: cbor_uint(&fields[4]),
    }
}

#[test]
fn the_offline_evaluator_reproduces_every_stated_claim() {
    check_stated_claims("exm3-members");
    check_stated_claims("exm3-ensemble");
    check_stated_claims("exm3-volume2");
}

fn check_stated_claims(name: &str) {
    let corpus = corpus();
    let manifest: Cbor = ok(ciborium::de::from_reader(bytes_of(name).as_slice()));
    let fields = cbor_array(&manifest);
    let rows: Vec<RawRow> = cbor_array(&fields[13])
        .iter()
        .map(|value| raw_row(value, &corpus.digests))
        .collect();
    let inputs: Vec<ArtifactClaimInputV1> = rows.iter().map(|row| row.input).collect();
    let evaluation = ok(ReplayClaimEvaluatorV1::evaluate(
        ErasureReplayClaimV1::Exact,
        &inputs,
    ));
    assert_eq!(
        export_claim_code_v1(evaluation.replay_claim()),
        cbor_uint(&fields[12])
    );
    assert_eq!(evaluation.artifacts().len(), rows.len());
    for artifact in evaluation.artifacts() {
        let digest = artifact.artifact_digest();
        let found = rows
            .iter()
            .find(|row| row.input.registration.artifact_digest() == digest);
        let row = ok(found.ok_or("an evaluated artifact matches no row"));
        let evaluated = (
            export_state_code_v1(artifact.redaction_state()),
            export_claim_code_v1(artifact.to()),
        );
        assert_eq!(evaluated, (row.state, row.claim));
    }
}

#[test]
fn the_manifest_rows_publish_exactly_the_evaluator_input() {
    check_published_inputs("exm3-members", &full_manifest());
    check_published_inputs("exm3-ensemble", &ensemble_manifest());
}

fn check_published_inputs(name: &str, fixture: &ExportManifestV3) {
    let corpus = corpus();
    let manifest: Cbor = ok(ciborium::de::from_reader(bytes_of(name).as_slice()));
    let raw: Vec<ArtifactClaimInputV1> = cbor_array(&cbor_array(&manifest)[13])
        .iter()
        .map(|value| raw_row(value, &corpus.digests).input)
        .collect();
    let rebuilt: Vec<ArtifactClaimInputV1> = fixture
        .members
        .iter()
        .map(|member| export_claim_input_v1(&member.row))
        .collect();
    assert_eq!(rebuilt, raw);
}

#[test]
fn an_export_without_data_members_claims_exact_without_the_evaluator() {
    let evaluation = ok(evaluate_export_manifest_v3(&empty_manifest()));
    assert_eq!(evaluation.replay_claim, ErasureReplayClaimV1::Exact);
    assert!(evaluation.members.is_empty());
    let refused = ReplayClaimEvaluatorV1::evaluate(ErasureReplayClaimV1::Exact, &[]);
    assert_eq!(refused.map(|_| ()), Err(ErasureErrorV1::ScopeInvalid));
}

fn serialized(fields: Vec<Cbor>) -> Vec<u8> {
    let mut out = Vec::new();
    ok(ciborium::ser::into_writer(&Cbor::Array(fields), &mut out));
    out
}

/// The record with field `index` replaced, re-serialized with `ciborium`.
fn with_field(bytes: &[u8], index: usize, value: Cbor) -> Vec<u8> {
    let record: Cbor = ok(ciborium::de::from_reader(bytes));
    let mut fields = cbor_array(&record).to_vec();
    fields[index] = value;
    serialized(fields)
}

/// Variants of a valid record that every closed decoder refuses.
fn malformed(valid: &[u8], maximum: usize) -> Vec<Vec<u8>> {
    let record: Cbor = ok(ciborium::de::from_reader(valid));
    let fields = cbor_array(&record).to_vec();
    assert_eq!(serialized(fields.clone()), valid);
    let mut extra = fields.clone();
    extra.push(Cbor::Null);
    let mut swapped = fields.clone();
    swapped.swap(0, 1);
    let mut trailing = valid.to_vec();
    trailing.push(0);
    let mut oversized = valid.to_vec();
    oversized.resize(maximum + 1, 0);
    let noncanonical = [&[0x98, valid[0] & 0x1f][..], &valid[1..]].concat();
    vec![
        serialized(extra),
        serialized(fields[..fields.len() - 1].to_vec()),
        serialized(swapped),
        with_field(valid, 0, Cbor::Text("EXX1".to_owned())),
        with_field(valid, 1, Cbor::Integer(2.into())),
        trailing,
        oversized,
        noncanonical,
    ]
}

fn assert_closed(
    valid: &[u8],
    maximum: usize,
    decode: &dyn Fn(&[u8]) -> Result<(), SubjectExportErrorV1>,
) {
    assert_eq!(decode(valid), Ok(()));
    for variant in malformed(valid, maximum) {
        assert_eq!(decode(&variant), CORRUPT);
    }
}

#[test]
fn every_record_is_closed() {
    for name in ["exq3-claim", "exq3-volume2-claim"] {
        assert_closed(&bytes_of(name), MAX_EXPORT_CLAIM_BYTES_V1, &|bytes| {
            decode_claim(bytes).map(|_| ())
        });
    }
    for name in ["exe3-root", "exe3-root-part2"] {
        assert_closed(&bytes_of(name), MAX_EXPORT_MEMBER_BYTES_V1, &|bytes| {
            decode_export_events_member_v1(bytes, actor()).map(|_| ())
        });
    }
    assert_closed(
        &bytes_of("exr1-present"),
        MAX_EXPORT_MEMBER_BYTES_V1,
        &|bytes| decode_export_revision_member_v1(bytes, actor()).map(|_| ()),
    );
    for name in ["exm3-members", "exm3-volume2"] {
        assert_closed(&bytes_of(name), MAX_EXPORT_MANIFEST_BYTES_V1, &|bytes| {
            decode_export_manifest_v3(bytes).map(|_| ())
        });
    }
}

/// The record forms of an export that was never split are not read.
#[test]
fn the_replaced_record_forms_are_refused() {
    for magic in ["EXQ1", "EXQ2"] {
        let claim = with_field(&bytes_of("exq3-claim"), 0, Cbor::Text(magic.to_owned()));
        assert_eq!(decode_claim(&claim).map(|_| ()), CORRUPT);
    }
    for magic in ["EXM1", "EXM2"] {
        let manifest = with_field(&bytes_of("exm3-members"), 0, Cbor::Text(magic.to_owned()));
        assert_eq!(decode_export_manifest_v3(&manifest).map(|_| ()), CORRUPT);
    }
    let former = with_field(&bytes_of("exe3-root"), 0, Cbor::Text("EXE2".to_owned()));
    let decoded = decode_export_events_member_v1(&former, actor());
    assert_eq!(decoded.map(|_| ()), CORRUPT);
    let former = with_field(&bytes_of("exc2-root"), 0, Cbor::Text("EXC1".to_owned()));
    let decoded = decode_export_ensemble_member_v1(&former, actor());
    assert_eq!(decoded.map(|_| ()), CORRUPT);
}

#[test]
fn the_reader_refuses_reserved_heads_bad_text_and_bad_booleans() {
    let claim = |bytes: &[u8]| decode_claim(bytes).map(|_| ());
    let mut reserved = bytes_of("exq3-claim");
    reserved[0] = 0x9c;
    assert_eq!(claim(&reserved), CORRUPT);
    let mut text = bytes_of("exq3-claim");
    text[2] = 0xff;
    assert_eq!(claim(&text), CORRUPT);
    let original = bytes_of("exq3-claim");
    let record: Cbor = ok(ciborium::de::from_reader(original.as_slice()));
    let mut timelines = cbor_array(&cbor_array(&record)[9]).to_vec();
    let mut first = cbor_array(&timelines[0]).to_vec();
    first[2] = Cbor::Integer(0.into());
    timelines[0] = Cbor::Array(first);
    assert_eq!(
        claim(&with_field(&original, 9, Cbor::Array(timelines))),
        CORRUPT
    );
}

fn claim_with(edit: impl FnOnce(&mut ExportClaimV3)) -> Result<(), SubjectExportErrorV1> {
    let mut claim = claim_fixture();
    edit(&mut claim);
    encode_claim(&claim).map(|_| ())
}

#[test]
fn a_claim_breaking_a_cut_rule_is_invalid() {
    let none = ExportIncludeV1 {
        events: false,
        revisions: false,
        ensemble: false,
    };
    assert_eq!(claim_with(|claim| claim.include = none), INVALID);
    let many: Vec<NonZeroU64> = (1..=65).map(nonzero).collect();
    assert_eq!(
        claim_with(|claim| claim.produced_under_epochs = many),
        INVALID
    );
    let repeated = vec![nonzero(3), nonzero(3)];
    assert_eq!(
        claim_with(|claim| claim.produced_under_epochs = repeated),
        INVALID
    );
    assert_eq!(
        claim_with(|claim| claim.produced_under_epochs.reverse()),
        INVALID
    );
    assert_eq!(claim_with(|claim| claim.timelines.swap(0, 1)), INVALID);
    assert_eq!(
        claim_with(|claim| claim.timelines[1] = claim.timelines[0].clone()),
        INVALID
    );
    assert_eq!(claim_with(|claim| claim.revisions.swap(0, 1)), INVALID);
    assert_eq!(
        claim_with(|claim| claim.revisions[1] = claim.revisions[0]),
        INVALID
    );
    assert_eq!(claim_with(|claim| claim.include.events = false), INVALID);
    assert_eq!(claim_with(|claim| claim.include.revisions = false), INVALID);
}

fn many_timelines(count: u128) -> Vec<ExportClaimTimelineV1> {
    (1..=count)
        .map(|index| ExportClaimTimelineV1 {
            timeline_id: TimelineId::from_ulid(Ulid::from(index)),
            local_head: 1,
            available_at_creation: true,
            later_parts: Vec::new(),
        })
        .collect()
}

fn many_revisions(count: u128) -> Vec<ExportClaimRevisionV1> {
    (1..=count)
        .map(|index| ExportClaimRevisionV1 {
            key: GatewayRevisionKeyV1::new(
                GatewayRevisionKindV1::Preference,
                index.to_be_bytes(),
                NonZeroU64::MIN,
            ),
            available_at_creation: true,
        })
        .collect()
}

#[test]
fn a_claim_pins_at_most_1022_data_members() {
    let sized = |timelines, revisions, later: &[u64]| {
        claim_with(|claim| {
            claim.timelines = many_timelines(timelines);
            claim.timelines[0].local_head = 2;
            claim.timelines[0].later_parts = later.to_vec();
            claim.revisions = many_revisions(revisions);
        })
    };
    assert_eq!(sized(1_000, 22, &[]), Ok(()));
    assert_eq!(sized(1_000, 23, &[]), INVALID);
    assert_eq!(sized(1_023, 0, &[]), INVALID);
    // Every part is one data member.
    assert_eq!(sized(1_000, 21, &[2]), Ok(()));
    assert_eq!(sized(1_000, 22, &[2]), INVALID);
}

#[test]
fn a_claim_of_one_class_and_64_epochs_is_valid() {
    let epochs: Vec<NonZeroU64> = (1..=64).map(nonzero).collect();
    let events_only = claim_with(|claim| {
        claim.include.revisions = false;
        claim.revisions.clear();
        claim.produced_under_epochs = epochs;
    });
    assert_eq!(events_only, Ok(()));
    let revisions_only = claim_with(|claim| {
        claim.include.events = false;
        claim.timelines.clear();
    });
    assert_eq!(revisions_only, Ok(()));
}

fn store_event(seed: u8, entity: EntityId, kind: &str) -> Event {
    Event {
        id: event_id(seed),
        entity,
        event_type: Kind::new(kind),
        payload: CanonicalBytes::from_vec(vec![seed]),
        wall_time: WallTime::from_micros(u64::from(seed) * 1_000),
        seq: Seq::from_u64(u64::from(seed)),
        causation_id: None,
        correlation_id: None,
        schema_version: SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: Some(EventOriginV1 {
            origin_timeline_id: timeline(0x21),
            origin_logical_seq: Seq::from_u64(u64::from(seed) + 10),
        }),
        payload_hash: Hash::from_bytes([seed; 32]),
    }
}

fn signed_event(seed: u8) -> Event {
    Event {
        signature: Some(Signature::from_bytes([0x99; 64])),
        signature_identity: Some(signed_context().identity),
        ..store_event(seed, actor(), "note.signed")
    }
}

#[test]
fn the_withheld_row_decision_checks_the_type_before_the_entity() {
    let events = [
        store_event(1, actor(), "note.kept"),
        store_event(2, actor(), "consent.granted.v1"),
        store_event(3, other(), "note.kept"),
        store_event(4, other(), "consent.granted.v1"),
    ];
    let rows = ok(export_event_rows_v1(&events, 4, actor()));
    let first = kept(1, "note.kept", &[1], 1);
    assert_eq!(rows[0], ExportEventRowV1::Kept(Box::new(first)));
    assert_eq!(
        rows[1..],
        [
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::SubjectControlledType),
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::OtherEntity),
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::SubjectControlledType),
        ]
    );
}

#[test]
fn a_signed_kept_row_carries_its_signing_context_and_an_unsigned_one_none() {
    let rows = ok(export_event_rows_v1(&[signed_event(1)], 1, actor()));
    let context = ExportSignedContextV1 {
        origin_logical_seq: 11,
        wall_time_micros: 1_000,
        ..signed_context()
    };
    let expected = ExportKeptEventV1 {
        signed: Some(context),
        ..kept(1, "note.signed", &[1], 1)
    };
    assert_eq!(rows, [ExportEventRowV1::Kept(Box::new(expected))]);
}

#[test]
fn rows_need_contiguous_local_sequences_up_to_the_head_and_whole_signatures() {
    let invalid = Err(SubjectExportErrorV1::Invalid);
    let first = store_event(1, actor(), "note.kept");
    let third = store_event(3, actor(), "note.kept");
    assert_eq!(
        export_event_rows_v1(&[first.clone(), third], 2, actor()),
        invalid
    );
    assert_eq!(
        export_event_rows_v1(std::slice::from_ref(&first), 2, actor()),
        invalid
    );
    assert_eq!(export_event_rows_v1(&[first], 0, actor()), invalid);
    let unbound = Event {
        signature_identity: None,
        ..signed_event(1)
    };
    assert_eq!(export_event_rows_v1(&[unbound], 1, actor()), invalid);
    let unplaced = Event {
        origin: None,
        ..signed_event(1)
    };
    assert_eq!(export_event_rows_v1(&[unplaced], 1, actor()), invalid);
    let identity_alone = Event {
        signature: None,
        ..signed_event(1)
    };
    assert_eq!(export_event_rows_v1(&[identity_alone], 1, actor()), invalid);
}

#[test]
fn an_events_member_never_keeps_another_subject_or_a_subject_controlled_row() {
    let encode = |row: ExportKeptEventV1| {
        let member = ExportEventsMemberV1 {
            rows: vec![ExportEventRowV1::Kept(Box::new(row))],
            ..fork_member()
        };
        encode_export_events_member_v1(&member, actor()).map(|_| ())
    };
    let foreign = ExportKeptEventV1 {
        entity: other(),
        ..kept(1, "note.kept", &[1], 1)
    };
    assert_eq!(encode(foreign), INVALID);
    assert_eq!(encode(kept(1, "consent.granted.v1", &[1], 1)), INVALID);
    let large = vec![0; MAX_EXPORT_MEMBER_BYTES_V1];
    assert_eq!(encode(kept(1, "note.kept", &large, 1)), INVALID);
}

#[test]
fn an_events_member_names_only_its_actor_and_whole_fork_coordinates() {
    let owned = ExportEventsMemberV1 {
        actor_owned: true,
        ..descendant_member()
    };
    let bytes = ok(encode_export_events_member_v1(&owned, actor()));
    let decode = |bytes: &[u8], actor| decode_export_events_member_v1(bytes, actor).map(|_| ());
    assert_eq!(decode(&bytes, actor()), Ok(()));
    assert_eq!(decode(&bytes, other()), CORRUPT);
    let partial = with_field(&bytes_of("exe3-fork"), 5, Cbor::Null);
    assert_eq!(decode(&partial, actor()), CORRUPT);
}

/// A Fork record holds no chain hash of its parent.
#[test]
fn a_member_that_holds_a_parent_chain_hash_is_corrupt() {
    let original = bytes_of("exe3-fork");
    let record: Cbor = ok(ciborium::de::from_reader(original.as_slice()));
    let mut fields = cbor_array(&record).to_vec();
    fields.insert(6, Cbor::Bytes(vec![0x73; 32]));
    let decoded = decode_export_events_member_v1(&serialized(fields), actor());
    assert_eq!(decoded.map(|_| ()), CORRUPT);
}

#[test]
fn a_kept_row_with_an_invalid_identity_is_corrupt() {
    let original = bytes_of("exe3-root");
    let record: Cbor = ok(ciborium::de::from_reader(original.as_slice()));
    let mut rows = cbor_array(&cbor_array(&record)[8]).to_vec();
    let mut signed = cbor_array(&rows[1]).to_vec();
    let mut identity = cbor_array(&signed[11]).to_vec();
    identity[0] = Cbor::Text(String::new());
    signed[11] = Cbor::Array(identity.clone());
    rows[1] = Cbor::Array(signed.clone());
    let empty_owner = with_field(&original, 8, Cbor::Array(rows.clone()));
    let decode = |bytes: &[u8]| decode_export_events_member_v1(bytes, actor()).map(|_| ());
    assert_eq!(decode(&empty_owner), CORRUPT);
    identity[0] = Cbor::Text("owner-a".to_owned());
    identity[1] = Cbor::Integer(10.into());
    signed[11] = Cbor::Array(identity);
    rows[1] = Cbor::Array(signed);
    assert_eq!(
        decode(&with_field(&original, 8, Cbor::Array(rows))),
        CORRUPT
    );
}

#[test]
fn a_revision_member_follows_its_store_state() {
    let tombstone = GatewayRevisionTombstoneV1::new(preference(), actor(), [0xa5; 32]);
    let record =
        GatewayRevisionRecordV1::new(tombstone, PRINCIPAL, mode(0x72, 3), br#"{"w":1}"#.to_vec());
    let present = GatewayRevisionStateV1::Present(record);
    assert_eq!(ExportRevisionMemberV1::from(&present), present_revision());
    let erased = GatewayRevisionStateV1::Erased(GatewayRevisionTombstoneV1::new(
        option_spec(),
        actor(),
        [0xee; 32],
    ));
    assert_eq!(
        ExportRevisionMemberV1::from(&erased),
        erased_revision_member()
    );
}

#[test]
fn a_revision_member_is_bounded_and_keeps_its_content_fields_together() {
    let mut large = present_revision();
    if let Some(present) = large.present.as_mut() {
        present.content = Zeroizing::new(vec![0; MAX_EXPORT_MEMBER_BYTES_V1]);
    }
    assert_eq!(
        encode_export_revision_member_v1(&large, actor()).map(|_| ()),
        INVALID
    );
    let decode = |bytes: Vec<u8>| decode_export_revision_member_v1(&bytes, actor()).map(|_| ());
    let present = bytes_of("exr1-present");
    assert_eq!(decode(with_field(&present, 7, Cbor::Null)), CORRUPT);
    assert_eq!(
        decode(with_field(&present, 2, Cbor::Integer(3.into()))),
        CORRUPT
    );
    assert_eq!(
        decode(with_field(&present, 4, Cbor::Integer(0.into()))),
        CORRUPT
    );
    let bad_mode = Cbor::Array(vec![
        Cbor::Text("BAD".to_owned()),
        Cbor::Bytes(vec![0x72; 32]),
        Cbor::Integer(3.into()),
    ]);
    assert_eq!(decode(with_field(&present, 8, bad_mode)), CORRUPT);
}

/// An `EXR1` never carries another subject's revision, as `EXE2` never
/// keeps another subject's row.
#[test]
fn a_revision_member_never_names_another_subject() {
    let foreign = ExportRevisionMemberV1 {
        subject: other(),
        ..present_revision()
    };
    assert_eq!(
        encode_export_revision_member_v1(&foreign, actor()).map(|_| ()),
        INVALID
    );
    let decoded = decode_export_revision_member_v1(&bytes_of("exr1-present"), other());
    assert_eq!(decoded.map(|_| ()), CORRUPT);
}

fn manifest_with(edit: impl FnOnce(&mut ExportManifestV3)) -> Result<(), SubjectExportErrorV1> {
    let mut manifest = full_manifest();
    edit(&mut manifest);
    encode_export_manifest_v3(&manifest).map(|_| ())
}

#[test]
fn a_manifest_breaking_a_header_rule_is_invalid() {
    let none = ExportIncludeV1 {
        events: false,
        revisions: false,
        ensemble: false,
    };
    assert_eq!(manifest_with(|manifest| manifest.include = none), INVALID);
    let many: Vec<GatewayModeBindingRecordV1> = (1..=65).map(|epoch| mode(0x72, epoch)).collect();
    assert_eq!(
        manifest_with(|manifest| manifest.produced_under = many),
        INVALID
    );
    assert_eq!(
        manifest_with(|manifest| manifest.produced_under.reverse()),
        INVALID
    );
    let repeated = vec![mode(0x72, 3), mode(0x76, 3)];
    assert_eq!(
        manifest_with(|manifest| manifest.produced_under = repeated),
        INVALID
    );
    assert_eq!(
        manifest_with(|manifest| manifest.members.swap(0, 1)),
        INVALID
    );
    assert_eq!(
        manifest_with(|manifest| manifest.members[1] = manifest.members[0]),
        INVALID
    );
    assert_eq!(
        manifest_with(|manifest| manifest.include.events = false),
        INVALID
    );
    assert_eq!(
        manifest_with(|manifest| manifest.include.revisions = false),
        INVALID
    );
}

#[test]
fn a_manifest_row_must_match_its_class_and_content() {
    use SubjectExportMemberFactV1 as Fact;
    assert_eq!(
        manifest_with(|manifest| manifest.members[0].row.fact = Fact::RevisionPresent),
        INVALID
    );
    assert_eq!(
        manifest_with(|manifest| manifest.members[4].row.fact = Fact::TimelineReadable),
        INVALID
    );
    let content = Some(content_of("exe3-fork"));
    assert_eq!(
        manifest_with(|manifest| manifest.members[3].row.content = content),
        INVALID
    );
    assert_eq!(
        manifest_with(|manifest| manifest.members[2].row.content = None),
        INVALID
    );
    let sized = |byte_size| ExportMemberContentV1 {
        digest: [0; 32],
        byte_size,
    };
    let limit = cbor::length(MAX_EXPORT_MEMBER_BYTES_V1);
    let at_limit = manifest_with(|manifest| manifest.members[2].row.content = Some(sized(limit)));
    assert_eq!(at_limit, Ok(()));
    let over = Some(sized(limit + 1));
    assert_eq!(
        manifest_with(|manifest| manifest.members[2].row.content = over),
        INVALID
    );
}

#[test]
fn a_manifest_part_starts_at_a_local_sequence() {
    let at = |index: usize, source| {
        let mut manifest = ensemble_manifest();
        manifest.members[index].row.source = source;
        encode_export_manifest_v3(&manifest).map(|_| ())
    };
    assert_eq!(
        at(0, ExportDataSourceV1::Timeline(timeline(0x21), 0)),
        INVALID
    );
    assert_eq!(
        at(3, ExportDataSourceV1::Ensemble(RESULTS_ROOT, 0)),
        INVALID
    );
}

fn readable_rows(count: u128) -> Vec<ExportManifestMemberV3> {
    (1..=count)
        .map(|index| {
            member(
                ExportDataSourceV1::Timeline(TimelineId::from_ulid(Ulid::from(index)), 1),
                SubjectExportMemberFactV1::TimelineReadable,
                Some(ExportMemberContentV1 {
                    digest: [0; 32],
                    byte_size: 1,
                }),
            )
        })
        .collect()
}

#[test]
fn a_manifest_lists_at_most_1022_data_members() {
    let sized = |count| manifest_with(|manifest| manifest.members = readable_rows(count));
    assert_eq!(sized(1_022), Ok(()));
    assert_eq!(sized(1_023), INVALID);
}

#[test]
fn a_manifest_with_a_wrong_stated_value_is_corrupt() {
    let decode = |bytes: Vec<u8>| decode_export_manifest_v3(&bytes).map(|_| ());
    let original = bytes_of("exm3-members");
    assert_eq!(
        decode(with_field(&original, 12, Cbor::Integer(0.into()))),
        CORRUPT
    );
    let record: Cbor = ok(ciborium::de::from_reader(original.as_slice()));
    let rows = cbor_array(&cbor_array(&record)[13]).to_vec();
    let edited = |field: usize, value: Cbor| {
        let mut rows = rows.clone();
        let mut second = cbor_array(&rows[1]).to_vec();
        second[field] = value;
        rows[1] = Cbor::Array(second);
        with_field(&original, 13, Cbor::Array(rows))
    };
    assert_eq!(decode(edited(0, Cbor::Integer(0.into()))), CORRUPT);
    assert_eq!(decode(edited(3, Cbor::Integer(0.into()))), CORRUPT);
    assert_eq!(decode(edited(4, Cbor::Integer(0.into()))), CORRUPT);
    assert_eq!(decode(edited(6, Cbor::Null)), CORRUPT);
    let unknown_state = Cbor::Array(
        [0, 0, 1, 0, 5]
            .map(|code| Cbor::Integer(code.into()))
            .to_vec(),
    );
    assert_eq!(decode(edited(8, unknown_state)), CORRUPT);
    let wrong_rule = Cbor::Array(
        [0, 0, 2, 0, 1]
            .map(|code| Cbor::Integer(code.into()))
            .to_vec(),
    );
    assert_eq!(decode(edited(8, wrong_rule)), CORRUPT);
}

/// A manifest of the given members, timelines first, each with its own source.
fn manifest_of(members: &[(bool, SubjectExportMemberFactV1)]) -> ExportManifestV3 {
    let rows = (1..)
        .zip(members)
        .map(|(seed, (_, fact))| {
            let source = if export_fact_is_timeline(*fact) {
                ExportDataSourceV1::Timeline(timeline(seed), 1)
            } else {
                ExportDataSourceV1::Revision(GatewayRevisionKeyV1::new(
                    GatewayRevisionKindV1::Preference,
                    [seed; 16],
                    NonZeroU64::MIN,
                ))
            };
            let content = ExportMemberContentV1 {
                digest: [seed; 32],
                byte_size: 1,
            };
            let without_bytes = matches!(
                fact,
                SubjectExportMemberFactV1::TimelineFrozen
                    | SubjectExportMemberFactV1::TimelineHidden
            );
            member(source, *fact, (!without_bytes).then_some(content))
        })
        .collect();
    ExportManifestV3 {
        include: BOTH,
        members: rows,
        ..empty_manifest()
    }
}

fn check_lifecycle(members: &mut [(bool, SubjectExportMemberFactV1)]) {
    members.sort_by_key(|(_, fact)| !export_fact_is_timeline(*fact));
    let manifest = manifest_of(members);
    let evaluation = ok(evaluate_export_manifest_v3(&manifest));
    let weakened = members
        .iter()
        .zip(&evaluation.members)
        .any(|((available, _), evaluated)| {
            *available
                && matches!(
                    evaluated.state,
                    ArtifactRedactionStateV1::EvidenceMissing
                        | ArtifactRedactionStateV1::StructuralOnly
                )
        });
    let lifecycle = export_lifecycle_v1(members);
    assert_eq!(lifecycle == SubjectExportLifecycleV1::Degraded, weakened);
    assert!(
        lifecycle == SubjectExportLifecycleV1::Exported
            || evaluation.replay_claim != ErasureReplayClaimV1::Exact
    );
}

#[test]
fn a_degraded_export_never_claims_exact() {
    let cases: Vec<(bool, SubjectExportMemberFactV1)> = [false, true]
        .into_iter()
        .flat_map(|available| EXPORT_MEMBER_FACTS_V1.map(|fact| (available, fact)))
        .collect();
    for first in &cases {
        for second in &cases {
            check_lifecycle(&mut [*first, *second]);
        }
    }
    assert_eq!(export_lifecycle_v1(&[]), SubjectExportLifecycleV1::Exported);
}

/// A hidden Timeline and a frozen one evaluate alike, and the manifest still
/// tells them apart.
#[test]
fn a_hidden_member_keeps_its_own_manifest_row() {
    use SubjectExportMemberFactV1::{TimelineFrozen, TimelineHidden};
    let hidden = manifest_of(&[(true, TimelineHidden)]);
    let frozen = manifest_of(&[(true, TimelineFrozen)]);
    let bytes = ok(encode_export_manifest_v3(&hidden));
    assert_ne!(bytes, ok(encode_export_manifest_v3(&frozen)));
    assert_eq!(ok(decode_export_manifest_v3(&bytes)), hidden);
    assert_eq!(
        ok(evaluate_export_manifest_v3(&hidden)),
        ok(evaluate_export_manifest_v3(&frozen))
    );
    assert_eq!(
        export_lifecycle_v1(&[(true, TimelineHidden)]),
        SubjectExportLifecycleV1::Degraded
    );
}

/// An `EXE3` header of an actor-owned root with no head, then `rows_head`.
fn events_header(rows_head: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x89, 0x64];
    bytes.extend_from_slice(b"EXE3");
    bytes.extend_from_slice(&[0x01, 0x50]);
    bytes.extend_from_slice(&[0x23; 16]);
    bytes.push(0x50);
    bytes.extend_from_slice(&[0x0a; 16]);
    bytes.extend_from_slice(&[0xf6, 0xf6, 0x00, 0x01]);
    bytes.extend_from_slice(rows_head);
    bytes
}

/// A list stops reading once its input is exhausted, whatever its count.
#[test]
fn a_row_list_stops_when_its_input_is_exhausted() {
    let decode = |bytes: &[u8]| decode_export_events_member_v1(bytes, actor()).map(|_| ());
    let mut short = events_header(&[0x83]);
    short.extend_from_slice(&[0, 0, 0]);
    assert_eq!(decode(&short), CORRUPT);
    let mut stated = events_header(&[0x9a, 0x00, 0x7f, 0xff, 0x00]);
    stated.resize(MAX_EXPORT_MEMBER_BYTES_V1, 0);
    assert_eq!(decode(&stated), CORRUPT);
}

#[test]
fn a_fixed_byte_string_of_the_wrong_length_is_corrupt() {
    let short = with_field(&bytes_of("exq3-claim"), 2, Cbor::Bytes(vec![0x01; 15]));
    assert_eq!(decode_claim(&short).map(|_| ()), CORRUPT);
}

fn largest_epochs() -> Vec<NonZeroU64> {
    (0..64)
        .map(|offset| nonzero(u64::MAX - 63 + offset))
        .collect()
}

fn largest_key(index: u128) -> GatewayRevisionKeyV1 {
    GatewayRevisionKeyV1::new(
        GatewayRevisionKindV1::OptionSpec,
        index.to_be_bytes(),
        NonZeroU64::MAX,
    )
}

/// The largest legal `EXQ3`, about 30.4 KB, is not refused by its decoder.
#[test]
fn the_largest_legal_claim_round_trips() {
    let revisions = (1..=1_022)
        .map(|index| ExportClaimRevisionV1 {
            key: largest_key(index),
            available_at_creation: true,
        })
        .collect();
    let claim = ExportClaimV3 {
        include: ExportIncludeV1 {
            events: false,
            revisions: true,
            ensemble: false,
        },
        produced_under_epochs: largest_epochs(),
        timelines: Vec::new(),
        revisions,
        ..claim_fixture()
    };
    let bytes = ok(encode_claim(&claim));
    assert!(bytes.len() > 30_000, "{}", bytes.len());
    assert_eq!(ok(decode_claim(&bytes)), claim);
}

/// The largest legal unsealed `EXM3`, about 122 KB, is not refused by its
/// decoder.
#[test]
fn the_largest_legal_manifest_round_trips() {
    let profile = ok(GatewayModeProfileRefV1::try_new(
        &"a".repeat(64),
        [0xff; 32],
    ));
    let produced_under = largest_epochs()
        .into_iter()
        .map(|epoch| GatewayModeBindingRecordV1::new(profile.clone(), epoch))
        .collect();
    let content = ExportMemberContentV1 {
        digest: [0xff; 32],
        byte_size: cbor::length(MAX_EXPORT_MEMBER_BYTES_V1),
    };
    let members = (1..=1_022)
        .map(|index| {
            member(
                ExportDataSourceV1::Revision(largest_key(index)),
                SubjectExportMemberFactV1::RevisionPresent,
                Some(content),
            )
        })
        .collect();
    let manifest = ExportManifestV3 {
        produced_under,
        members,
        ..empty_manifest()
    };
    let bytes = ok(encode_export_manifest_v3(&manifest));
    assert!(bytes.len() > 120_000, "{}", bytes.len());
    assert_eq!(ok(decode_export_manifest_v3(&bytes)), manifest);
}

/// A list of three stated items whose first item exhausts the reader reads
/// no second item: without the exhaustion check it would read three.
#[test]
fn a_list_reads_no_item_once_its_input_is_exhausted() {
    let input = [0x83, 0xff, 0x00, 0x00];
    let mut reader = ExportReaderV1::export_over(&input, input.len());
    let mut calls = 0_u32;
    let items = reader.export_list(usize::MAX, |reader| {
        calls += 1;
        reader.export_uint()
    });
    assert_eq!((calls, items.len()), (1, 1));
}

/// A 15-byte string read as a 16-byte one exhausts the reader, so the byte
/// after it is never read.
#[test]
fn a_fixed_byte_string_of_the_wrong_length_exhausts_the_reader() {
    let mut input = vec![0x4f];
    input.extend_from_slice(&[0x01; 15]);
    input.push(0x00);
    let mut reader = ExportReaderV1::export_over(&input, input.len());
    assert_eq!(reader.export_fixed::<16>(), [0; 16]);
    assert!(reader.rest.is_empty());
}

/// Every bound and record constant of the module, against its literal value.
#[test]
fn the_export_constants_have_their_adr_142_values() {
    assert_eq!(SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1, "export.request.v1");
    assert_eq!(SUBJECT_EXPORT_REQUEST_SCHEMA_VERSION_V1, 1);
    assert_eq!(MAX_EXPORT_CLAIM_BYTES_V1, 32_768);
    assert_eq!(MAX_EXPORT_MEMBERS_V1, 1_024);
    assert_eq!(MAX_EXPORT_DATA_MEMBERS_V1, 1_022);
    assert_eq!(MAX_EXPORT_MEMBER_BYTES_V1, 8_388_608);
    assert_eq!(MAX_EXPORT_BYTES_V1, 16_777_216);
    assert_eq!(MAX_EXPORT_READ_BYTES_V1, 16_777_216);
    assert_eq!(EXPORT_READ_EVENT_OVERHEAD_V1, 64);
    assert_eq!(MAX_EXPORT_MANIFEST_BYTES_V1, 262_144);
    assert_eq!(MAX_EXPORT_MODE_PROFILES_V1, 64);
    assert_eq!(EXPORT_READ_CHUNK_EVENTS_V1, 256);
    assert_eq!(EXPORT_READ_CALL_BYTES_V1, 2_097_152);
    assert_eq!(MAX_EXPORT_PART_READ_BYTES_V1, 8_388_608);
    assert_eq!(SUBJECT_EXPORT_VOLUME_EVENT_TYPE_V1, "export.volume.v1");
}

const NO_CLASS: ExportIncludeV1 = ExportIncludeV1 {
    events: false,
    revisions: false,
    ensemble: false,
};

/// A claim that includes no class is refused even with an empty cut, so
/// only the include rule refuses it.
#[test]
fn a_claim_including_no_class_is_refused() {
    let empty = |claim: &mut ExportClaimV3| {
        claim.include = NO_CLASS;
        claim.timelines.clear();
        claim.revisions.clear();
    };
    assert_eq!(claim_with(empty), INVALID);
    let mut bytes = bytes_of("exq3-claim");
    for index in [4, 9, 10] {
        bytes = with_field(&bytes, index, Cbor::Array(Vec::new()));
    }
    assert_eq!(decode_claim(&bytes).map(|_| ()), CORRUPT);
}

/// A manifest that includes no class is refused even without members.
#[test]
fn a_manifest_including_no_class_is_refused() {
    let manifest = ExportManifestV3 {
        include: NO_CLASS,
        ..empty_manifest()
    };
    assert_eq!(encode_export_manifest_v3(&manifest).map(|_| ()), INVALID);
    let bytes = with_field(&bytes_of("exm3-empty"), 5, Cbor::Array(Vec::new()));
    assert_eq!(decode_export_manifest_v3(&bytes).map(|_| ()), CORRUPT);
}

#[test]
fn every_ensemble_record_is_closed() {
    for name in ["exc2-root", "exc2-root-part2"] {
        assert_closed(&bytes_of(name), MAX_EXPORT_MEMBER_BYTES_V1, &|bytes| {
            decode_export_ensemble_member_v1(bytes, actor()).map(|_| ())
        });
    }
    let foreign = decode_export_ensemble_member_v1(&bytes_of("exc2-root"), other());
    assert_eq!(foreign.map(|_| ()), CORRUPT);
}

/// The rows of one record, as `ciborium` values.
fn rows_of(name: &str, field: usize) -> Cbor {
    let record: Cbor = ok(ciborium::de::from_reader(bytes_of(name).as_slice()));
    cbor_array(&record)[field].clone()
}

#[test]
fn an_ensemble_member_has_no_kept_row_and_an_events_member_no_disclosed_row() {
    let kept_rows = with_field(&bytes_of("exc2-root"), 8, rows_of("exe3-root", 8));
    let decoded = decode_export_ensemble_member_v1(&kept_rows, actor());
    assert_eq!(decoded.map(|_| ()), CORRUPT);
    let disclosed_rows = with_field(&bytes_of("exe3-root"), 8, rows_of("exc2-root", 8));
    let decoded = decode_export_events_member_v1(&disclosed_rows, actor());
    assert_eq!(decoded.map(|_| ()), CORRUPT);
}

#[test]
fn an_ensemble_member_never_discloses_a_subject_controlled_type() {
    let row = disclosed(0x3a, "consent.granted.v1", b"record");
    let member = ExportEnsembleMemberV1 {
        rows: vec![ExportEnsembleRowV1::Disclosed(Box::new(row))],
        ..ensemble_member()
    };
    let encoded = encode_export_ensemble_member_v1(&member, actor());
    assert_eq!(encoded.map(|_| ()), INVALID);
}

#[test]
fn an_ensemble_member_is_at_most_eight_mebibytes() {
    let row = disclosed(
        0x3a,
        "gateway.counterfactual.result.v1",
        &vec![0; MAX_EXPORT_MEMBER_BYTES_V1],
    );
    let member = ExportEnsembleMemberV1 {
        rows: vec![ExportEnsembleRowV1::Disclosed(Box::new(row))],
        ..ensemble_member()
    };
    let encoded = encode_export_ensemble_member_v1(&member, actor());
    assert_eq!(encoded.map(|_| ()), INVALID);
}

/// The record of every Event of type `note.kept`, none for another type, and
/// a refusal for `note.broken`.
fn disclose_kept(event: &Event) -> Result<Option<Vec<u8>>, SubjectExportErrorV1> {
    match event.event_type.as_str() {
        "note.broken" => Err(SubjectExportErrorV1::Corrupt),
        kind => Ok((kind == "note.kept").then(|| event.payload.as_slice().to_vec())),
    }
}

#[test]
fn an_ensemble_row_is_withheld_by_type_or_else_disclosed_by_its_record() {
    let events = [
        store_event(1, other(), "note.kept"),
        store_event(2, actor(), "consent.granted.v1"),
        store_event(3, actor(), "note.other"),
    ];
    let rows = ok(export_ensemble_rows_from_v1(&events, 1, &disclose_kept));
    let kept = disclosed(1, "note.kept", &[1]);
    assert_eq!(
        rows,
        [
            ExportEnsembleRowV1::Disclosed(Box::new(kept)),
            ExportEnsembleRowV1::Withheld(ExportEnsembleWithheldV1::SubjectControlledType),
            ExportEnsembleRowV1::Withheld(ExportEnsembleWithheldV1::NotExported),
        ]
    );
}

#[test]
fn ensemble_rows_need_contiguous_sequences_up_to_the_head_and_a_record() {
    let rows = |events: &[Event], count| {
        export_ensemble_rows_from_v1(events, 1, &disclose_kept).and_then(|rows| {
            let head = ensemble_head(4, 1);
            let mut writer = ExportMemberWriterV1::ensemble(head, actor(), Some(count), false);
            writer.push_ensemble_rows(&rows);
            writer.finish().map(|_| ())
        })
    };
    let first = store_event(1, actor(), "note.kept");
    let third = store_event(3, actor(), "note.kept");
    assert_eq!(rows(&[first.clone(), third], 2), INVALID);
    assert_eq!(rows(std::slice::from_ref(&first), 2), INVALID);
    let broken = store_event(2, actor(), "note.broken");
    assert_eq!(rows(&[first, broken], 2), CORRUPT);
}

#[test]
fn the_results_root_is_pinned_only_for_the_ensemble_class() {
    let without = |claim: &mut ExportClaimV3| {
        *claim = ensemble_claim();
        claim.include = BOTH;
    };
    assert_eq!(claim_with(without), INVALID);
    let only = |claim: &mut ExportClaimV3| {
        *claim = ensemble_claim();
        claim.include.events = false;
    };
    assert_eq!(claim_with(only), INVALID);
    let include = rows_of("exq3-claim", 4);
    let bytes = with_field(&bytes_of("exq3-ensemble"), 4, include);
    assert_eq!(decode_claim(&bytes).map(|_| ()), CORRUPT);
}

#[test]
fn a_claim_pins_at_most_one_results_root() {
    let claim = ensemble_claim();
    let two_roots = |_actor: EntityId, pinned: TimelineId| pinned != timeline(0x21);
    assert_eq!(
        encode_export_claim_v3(&claim, &two_roots).map(drop),
        INVALID
    );
}

#[test]
fn a_manifest_holds_one_results_root_after_the_revisions() {
    let with = |edit: fn(&mut ExportManifestV3)| {
        let mut manifest = ensemble_manifest();
        edit(&mut manifest);
        encode_export_manifest_v3(&manifest).map(|_| ())
    };
    assert_eq!(with(|_| {}), Ok(()));
    assert_eq!(with(|manifest| manifest.include.ensemble = false), INVALID);
    assert_eq!(with(|manifest| manifest.members.swap(2, 3)), INVALID);
    assert_eq!(
        with(|manifest| manifest.members.push(member(
            ExportDataSourceV1::Ensemble(timeline(0x31), 1),
            SubjectExportMemberFactV1::TimelineReadable,
            Some(content_of("exc2-root")),
        ))),
        INVALID
    );
    assert_eq!(
        with(|manifest| manifest.members[3].row.fact = SubjectExportMemberFactV1::RevisionPresent),
        INVALID
    );
}

#[test]
fn a_kept_buffer_grows_into_a_new_one_only_when_it_is_full() {
    let mut kept = Zeroizing::default();
    let mut capacities = Vec::new();
    for bytes in [&[1, 2, 3][..], &[4], &[5, 6], &[7; 10]] {
        export_extend_wiped(&mut kept, bytes);
        capacities.push(kept.capacity());
    }
    assert_eq!(capacities, [3, 6, 6, 16]);
    assert_eq!(kept.len(), 16);
    assert_eq!(kept.get(..6), Some(&[1, 2, 3, 4, 5, 6][..]));
}

const fn events_head(part: &ExportEventsMemberV1) -> ExportEventsHeadV1 {
    ExportEventsHeadV1 {
        timeline_id: part.timeline_id,
        actor_owned: part.actor_owned,
        fork: part.fork,
        local_head: part.local_head,
        first_local_seq: part.first_local_seq,
    }
}

const fn ensemble_head(local_head: u64, first_local_seq: u64) -> ExportEnsembleHeadV1 {
    ExportEnsembleHeadV1 {
        timeline_id: RESULTS_ROOT,
        local_head,
        first_local_seq,
    }
}

/// Write the rows of an `events` part one at a time and check what is written.
fn check_written_events(name: &str, count: Option<u64>, keep_bytes: bool) {
    let bytes = bytes_of(name);
    let part = ok(decode_export_events_member_v1(&bytes, actor()));
    let head = events_head(&part);
    let mut writer = ExportMemberWriterV1::events(head, actor(), count, keep_bytes);
    assert_eq!(writer.next_position(), part.first_local_seq);
    assert_eq!(writer.rows(), 0);
    for row in &part.rows {
        writer.push_event_rows(std::slice::from_ref(row));
    }
    let rows = ok(u64::try_from(part.rows.len()));
    assert_eq!(writer.rows(), rows);
    assert_eq!(writer.next_position(), part.first_local_seq + rows);
    assert_eq!(writer.size_with(0, 0), bytes.len());
    let written = ok(writer.finish());
    assert_eq!(
        written.digest,
        count.map(|_| export_member_digest_v1(&bytes))
    );
    assert_eq!(written.byte_size, ok(u64::try_from(bytes.len())));
    let withheld = part
        .rows
        .iter()
        .any(|row| matches!(row, ExportEventRowV1::Withheld(_)));
    assert_eq!(written.withheld, withheld);
    // A writer without a row count always holds the bytes.
    let holds = keep_bytes || count.is_none();
    assert_eq!(written.bytes, holds.then(|| Zeroizing::new(bytes)));
}

#[test]
fn a_member_written_row_by_row_is_the_encoded_member() {
    for name in ["exe3-root", "exe3-root-part2"] {
        for count in [Some(2), None] {
            for keep_bytes in [true, false] {
                check_written_events(name, count, keep_bytes);
            }
        }
    }
}

#[test]
fn an_ensemble_part_written_row_by_row_is_the_encoded_member() {
    for name in ["exc2-root", "exc2-root-part2"] {
        let bytes = bytes_of(name);
        let part = ok(decode_export_ensemble_member_v1(&bytes, actor()));
        let head = ensemble_head(part.local_head, part.first_local_seq);
        for count in [Some(2), None] {
            let mut writer = ExportMemberWriterV1::ensemble(head, actor(), count, true);
            for row in &part.rows {
                writer.push_ensemble_rows(std::slice::from_ref(row));
            }
            assert_eq!(writer.next_position(), part.first_local_seq + 2);
            let written = ok(writer.finish());
            assert_eq!(
                written.digest,
                count.map(|_| export_member_digest_v1(&bytes))
            );
            assert_eq!(written.withheld, name == "exc2-root-part2");
            assert_eq!(written.bytes, Some(Zeroizing::new(bytes.clone())));
        }
    }
}

#[test]
fn a_writer_finishes_only_with_the_rows_it_was_started_with() {
    let part = fork_member();
    let finish = |count: u64, pushed: usize| {
        let head = events_head(&part);
        let mut writer = ExportMemberWriterV1::events(head, actor(), Some(count), false);
        writer.push_event_rows(&part.rows[..pushed]);
        writer.finish().map(|_| ())
    };
    assert_eq!(finish(0, 0), Ok(()));
    assert_eq!(finish(1, 1), Ok(()));
    assert_eq!(finish(1, 0), INVALID);
    assert_eq!(finish(0, 1), INVALID);
}

#[test]
fn a_writer_refuses_a_row_that_may_not_be_disclosed() {
    let head = events_head(&fork_member());
    let mut writer = ExportMemberWriterV1::events(head, actor(), None, false);
    let foreign = ExportKeptEventV1 {
        entity: other(),
        ..kept(1, "note.kept", &[1], 1)
    };
    writer.push_event_rows(&[ExportEventRowV1::Kept(Box::new(foreign))]);
    writer.push_event_rows(&fork_member().rows);
    assert_eq!(writer.finish().map(|_| ()), INVALID);
    let mut writer = ExportMemberWriterV1::ensemble(ensemble_head(4, 1), actor(), None, false);
    let row = disclosed(0x3a, "consent.granted.v1", b"record");
    writer.push_ensemble_rows(&[ExportEnsembleRowV1::Disclosed(Box::new(row))]);
    assert_eq!(writer.finish().map(|_| ()), INVALID);
}

/// The size of a part grows with the head of its row array and its rows.
#[test]
fn a_writer_sizes_a_part_with_more_rows_than_it_holds() {
    let head = events_head(&root_member());
    let mut writer = ExportMemberWriterV1::events(head, actor(), None, false);
    let empty = writer.size_with(0, 0);
    assert_eq!(writer.size_with(23, 0), empty);
    assert_eq!(writer.size_with(24, 0), empty + 1);
    assert_eq!(writer.size_with(1, 100), empty + 100);
    let rows = root_member().rows;
    writer.push_event_rows(&rows[..1]);
    let first = export_event_row_len_v1(1, &rows[0]);
    assert_eq!(writer.size_with(0, 0), empty + first);
    assert_eq!(writer.size_with(22, 7), empty + first + 7);
    assert_eq!(writer.size_with(23, 7), empty + first + 8);
}

#[test]
fn a_row_length_is_the_length_of_its_encoding() {
    let withheld = ExportEventRowV1::Withheld(ExportWithheldReasonV1::OtherEntity);
    // An array head, the tag, the position and the reason.
    assert_eq!(export_event_row_len_v1(1, &withheld), 4);
    assert_eq!(export_event_row_len_v1(24, &withheld), 5);
    let withheld = ExportEnsembleRowV1::Withheld(ExportEnsembleWithheldV1::NotExported);
    assert_eq!(export_ensemble_row_len_v1(1, &withheld), 4);
    assert_eq!(export_ensemble_row_len_v1(256, &withheld), 6);
}

#[test]
fn the_read_cost_of_an_event_is_its_payload_and_type_plus_64() {
    let event = store_event(1, actor(), "note.kept");
    assert_eq!(export_event_read_cost_v1(&event), 1 + 9 + 64);
}

#[test]
fn the_rows_of_a_later_part_start_at_its_first_sequence() {
    let events = [
        store_event(3, actor(), "note.kept"),
        store_event(4, other(), "note.kept"),
    ];
    let rows = ok(export_event_rows_from_v1(&events, 3, actor()));
    let first = kept(3, "note.kept", &[3], 3);
    assert_eq!(
        rows,
        [
            ExportEventRowV1::Kept(Box::new(first)),
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::OtherEntity),
        ]
    );
    let early = export_event_rows_from_v1(&events, 1, actor());
    assert_eq!(early.map(|_| ()), INVALID);
    let rows = ok(export_ensemble_rows_from_v1(&events, 3, &disclose_kept));
    assert_eq!(rows.len(), 2);
    let early = export_ensemble_rows_from_v1(&events, 2, &disclose_kept);
    assert_eq!(early.map(|_| ()), INVALID);
}

/// A part starts at a local sequence and its rows end at or before the head.
#[test]
fn a_part_stays_within_the_head_of_its_timeline() {
    let events = |first_local_seq, local_head| {
        let part = ExportEventsMemberV1 {
            first_local_seq,
            local_head,
            ..root_member_part2()
        };
        encode_export_events_member_v1(&part, actor()).map(|_| ())
    };
    let ensemble = |first_local_seq, local_head| {
        let part = ExportEnsembleMemberV1 {
            first_local_seq,
            local_head,
            ..ensemble_member_part2()
        };
        encode_export_ensemble_member_v1(&part, actor()).map(|_| ())
    };
    for part in [events(3, 4), ensemble(3, 4), events(3, 9), ensemble(3, 9)] {
        assert_eq!(part, Ok(()));
    }
    for part in [events(4, 4), ensemble(4, 4), events(0, 4), ensemble(0, 4)] {
        assert_eq!(part, INVALID);
    }
}

/// A part of exactly 8 MiB is written; one byte more is not.
#[test]
fn a_part_of_exactly_eight_mebibytes_is_allowed() {
    let sized = |length: usize| {
        let row = kept(1, "note.kept", &vec![0; length], 1);
        let part = ExportEventsMemberV1 {
            rows: vec![ExportEventRowV1::Kept(Box::new(row))],
            ..fork_member()
        };
        encode_export_events_member_v1(&part, actor())
    };
    let start = 65_536;
    let base = ok(sized(start)).len();
    let largest = start + MAX_EXPORT_MEMBER_BYTES_V1 - base;
    assert_eq!(ok(sized(largest)).len(), MAX_EXPORT_MEMBER_BYTES_V1);
    assert_eq!(sized(largest + 1).map(|_| ()), INVALID);
}
