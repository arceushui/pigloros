//! The Subject Export store commands on a bound in-memory host (ADR-142 S2
//! test plan). The fixtures are shared with the Gateway-level tests of
//! [`crate::subject_export`].

use std::error::Error;

use pos_core::{
    ErasureRecoveryLimitsV1, ErasureReplayClaimV1, GatewayModeBindingHostV1,
    GatewayModeProfileRefV1, GatewayRevisionKindV1,
};
use pos_runtime::{
    decode_export_events_member_v1, decode_export_manifest_v1, decode_export_revision_member_v1,
    export_claim_entity_v1, subject_export_claim_key_v1, ExportWithheldReasonV1,
    SubjectExportLifecycleV1, EXPORT_READ_CHUNK_EVENTS_V1, MAX_EXPORT_MEMBER_BYTES_V1,
};
use pos_store::StoreConfig;
use ulid::Ulid;

use super::*;
use crate::{
    executor::decision_preview::tests::{erase, raw_revision},
    host_timelines::HostTimelinesV1,
    mode_profile::{test_attach_host, test_binding, test_bound_host, GatewayModeProfileIdV1},
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// The Principal of every fixture claim.
pub(crate) const PRINCIPAL: [u8; 16] = [9; 16];
/// The `events`-only request, the one a store without P6 can admit.
pub(crate) const EVENTS: ExportIncludeV1 = ExportIncludeV1 {
    events: true,
    revisions: false,
};
const BOTH: ExportIncludeV1 = ExportIncludeV1 {
    events: true,
    revisions: true,
};
/// The answer of a binding port that cannot be read.
const UNAVAILABLE_BINDING: &str =
    "Store(Storage(\"gateway execution-mode binding is unavailable\"))";
/// The golden GMP1 digests `scripts/check_gateway_contract.py` pins.
const LOCAL_DIGEST: &str = "26d6c7e75b11df673a1ef2d3210733b4ca431648eab0b9ae93bf4a6f6e69da3f";
const AIR_GAPPED_DIGEST: &str = "455883a475edbf5cc24907a03e6e46a476ceec6227ecdb8429999646dac447e5";

fn digest_of(text: &str) -> Result<[u8; 32], String> {
    let mut bytes = [0; 32];
    for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let pair = std::str::from_utf8(pair).map_err(|error| error.to_string())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|error| error.to_string())?;
    }
    Ok(bytes)
}

/// The value of an export result, or its refusal as a test error.
pub(crate) fn ok<T>(result: ExportResult<T>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

/// The refusal of an export result, as text.
pub(crate) fn refusal<T>(result: ExportResult<T>) -> String {
    result
        .err()
        .map_or_else(String::new, |error| format!("{error:?}"))
}

fn unbound_host() -> TestResult<ErasureExecutionHostV1> {
    Ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?)
}

fn host() -> TestResult<ErasureExecutionHostV1> {
    let mut host = unbound_host()?;
    drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
    Ok(host)
}

fn admission(limits: ExportLimitsV1) -> ExportAdmissionV1 {
    ExportAdmissionV1 {
        limits,
        quota: Arc::default(),
        host_roots: HostTimelinesV1::new(None).roots(),
    }
}

/// A fresh request of `actor` under `key` for `include`.
pub(crate) fn commit(actor: EntityId, key: &str, include: ExportIncludeV1) -> ExportCommitV1 {
    ExportCommitV1 {
        principal_id: PRINCIPAL,
        actor,
        include,
        claim_key: subject_export_claim_key_v1(PRINCIPAL, actor, key),
        consent_ref: EventId::from_ulid(Ulid::from_bytes([5; 16])),
        consent_digest: [6; 32],
    }
}

/// Append one Event of `entity` with `kind` and `payload` to `timeline`.
pub(crate) fn append(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
    entity: EntityId,
    kind: &str,
    payload: Vec<u8>,
) -> TestResult<Event> {
    let draft = EventDraft::new(entity, Kind::new(kind), CanonicalBytes::from_vec(payload));
    host.command_sender()?
        .append(timeline, &[draft])?
        .into_iter()
        .next()
        .ok_or_else(|| "nothing was appended".into())
}

/// A root owned by `actor` with `count` of its own one-byte Events.
pub(crate) fn owned_root(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    count: u8,
) -> TestResult<TimelineId> {
    let root = host.command_sender()?.create_owned_timeline("t", actor)?;
    for byte in 0..count {
        append(host, root.id(), actor, "note", vec![byte])?;
    }
    Ok(root.id())
}

/// Admit `commit` now, under `admission`.
fn admit(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
) -> ExportResult<AdmittedExportV1> {
    commit_subject_export(host, commit, admission, Instant::now())
}

/// The first page of `export_id` as `actor` reads it.
fn page(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    export_id: EventId,
    cursor: Option<SubjectExportCursorV1>,
) -> ExportResult<SubjectExportPageV1> {
    let read = ExportPageReadV1 {
        export_id,
        principal_id: PRINCIPAL,
        actor,
        cursor,
    };
    read_subject_export_page(host, &read, &ExportLimitsV1::SERVED, Instant::now())
}

/// The bytes of member `index` of `export_id` as `actor` reads it.
fn member(
    host: &mut ErasureExecutionHostV1,
    actor: EntityId,
    export_id: EventId,
    index: u64,
) -> ExportResult<Vec<u8>> {
    let read = ExportMemberReadV1 {
        export_id,
        principal_id: PRINCIPAL,
        actor,
        index,
    };
    build_subject_export_member(host, &read, &ExportLimitsV1::SERVED, Instant::now())
}

/// Every Event of the `exports` Timeline.
pub(crate) fn exports_events(host: &mut ErasureExecutionHostV1) -> Result<Vec<Event>, String> {
    ok(scan_subject_exports(host)).map(|scan| scan.events)
}

/// Append one Event to the `exports` Timeline outside every check, as a
/// store fault or another writer would.
fn raw(
    host: &mut ErasureExecutionHostV1,
    entity: EntityId,
    kind: &str,
    payload: Vec<u8>,
) -> TestResult<Event> {
    let recorded = ok(export_timeline_recorded(host))?;
    ok(open_subject_exports_timeline(host, recorded))?;
    append(host, subject_exports_timeline(), entity, kind, payload)
}

/// A claim of the fixture Principal and `actor`, bound to the current
/// binding, with `timelines` and `revisions` pinned.
fn claim_of(
    actor: EntityId,
    timelines: Vec<ExportClaimTimelineV1>,
    revisions: Vec<ExportClaimRevisionV1>,
) -> Result<ExportClaimV1, String> {
    Ok(ExportClaimV1 {
        principal_id: PRINCIPAL,
        actor_entity_id: actor,
        include: BOTH,
        consent_ref: EventId::from_ulid(Ulid::from_bytes([5; 16])),
        consent_digest: [6; 32],
        mode_profile_digest: digest_of(LOCAL_DIGEST)?,
        produced_under_epochs: Vec::new(),
        timelines,
        revisions,
    })
}

/// Write `claim` as a raw `export.request.v1` Event under `key`.
fn raw_claim(
    host: &mut ErasureExecutionHostV1,
    claim: &ExportClaimV1,
    key: &str,
) -> TestResult<EventId> {
    let payload = encode_export_claim_v1(claim).map_err(|error| error.to_string())?;
    let entity = export_claim_entity_v1(&subject_export_claim_key_v1(
        PRINCIPAL,
        claim.actor_entity_id,
        key,
    ));
    raw(host, entity, SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1, payload).map(|event| event.id)
}

const fn pinned(
    timeline_id: TimelineId,
    local_head: u64,
    available: bool,
) -> ExportClaimTimelineV1 {
    ExportClaimTimelineV1 {
        timeline_id,
        local_head,
        available_at_creation: available,
    }
}

#[test]
fn a_fresh_export_appends_one_claim_and_an_exact_retry_returns_it() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 2)?;
    let admission = admission(ExportLimitsV1::SERVED);
    let fresh = commit(actor, "k-1", EVENTS);
    let admitted = ok(admit(&mut host, &fresh, &admission))?;
    let stored = exports_events(&mut host)?;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, admitted.export_id);
    assert_eq!(stored[0].event_type.as_str(), "export.request.v1");
    assert_eq!(stored[0].entity, export_claim_entity_v1(&fresh.claim_key));
    assert_eq!(
        decode_export_claim_v1(stored[0].payload.as_slice()),
        Ok(admitted.claim.clone())
    );
    assert_eq!(admitted.claim.timelines, [pinned(root, 2, true)]);
    assert!(admitted.claim.revisions.is_empty());
    assert_eq!(admitted.claim.produced_under_epochs, [NonZeroU64::MIN]);
    assert_eq!(admitted.claim.mode_profile_digest, digest_of(LOCAL_DIGEST)?);
    assert_eq!(admitted.claim.consent_digest, [6; 32]);
    // The Timeline is the host's: found by its derived identity, unowned.
    let timeline = host
        .read_sender()?
        .timeline(subject_exports_timeline())?
        .ok_or("the exports Timeline is recorded")?;
    assert_eq!(timeline.meta.name.as_deref(), Some("exports"));
    assert!(timeline.meta.owner.is_none());
    // The lookup and the commit's re-lookup answer the stored claim, and
    // nothing is appended.
    assert_eq!(
        ok(lookup_subject_export(&mut host, &fresh))?,
        Some(admitted.clone())
    );
    assert_eq!(ok(admit(&mut host, &fresh, &admission))?, admitted);
    assert_eq!(exports_events(&mut host)?.len(), 1);
    // The same key with another request conflicts before anything else.
    let other = commit(actor, "k-1", BOTH);
    assert_eq!(
        refusal(lookup_subject_export(&mut host, &other)),
        "IdempotencyConflict"
    );
    assert_eq!(
        refusal(admit(&mut host, &other, &admission)),
        "IdempotencyConflict"
    );
    Ok(())
}

/// The derived identity and the name of the `exports` Timeline (P21). The
/// ID is the 128-bit prefix of the BLAKE3 derive-key of its context,
/// computed by an independent pure-Python BLAKE3.
#[test]
fn the_exports_timeline_has_its_derived_identity() {
    assert_eq!(
        subject_exports_timeline().to_string(),
        "00342S9C7Y1MKAXZ94W9PCWWZB"
    );
    assert_eq!(SUBJECT_EXPORTS_TIMELINE_NAME, "exports");
    assert!(HostTimelinesV1::new(None).contains(subject_exports_timeline()));
}

#[test]
fn the_scope_follows_ownership_and_fork_lineage_and_the_cut_is_pinned() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 2)?;
    let fork = host
        .command_sender()?
        .fork_timeline(root, Seq::from_u64(1), "f")?
        .id();
    append(&mut host, fork, actor, "note", vec![9])?;
    // Not members: another actor's root and an unowned root such as a room.
    owned_root(&mut host, EntityId::new(), 1)?;
    host.command_sender()?.create_timeline("room")?;
    let admitted = ok(admit(
        &mut host,
        &commit(actor, "k-1", EVENTS),
        &admission(ExportLimitsV1::SERVED),
    ))?;
    let mut expected = vec![pinned(root, 2, true), pinned(fork, 1, true)];
    expected.sort_by_key(|timeline| timeline.timeline_id);
    assert_eq!(admitted.claim.timelines, expected);
    let before = ok(page(&mut host, actor, admitted.export_id, None))?;
    assert_eq!(before.member_count, 3);
    // An append after creation changes no member and no index.
    append(&mut host, root, actor, "note", vec![7])?;
    assert_eq!(
        ok(page(&mut host, actor, admitted.export_id, None))?,
        before
    );
    // The Fork's member holds only its own segment, with its Fork point.
    let index = 1 + expected
        .iter()
        .position(|timeline| timeline.timeline_id == fork)
        .ok_or("fork")?;
    let bytes = ok(member(
        &mut host,
        actor,
        admitted.export_id,
        u64::try_from(index)?,
    ))?;
    let decoded =
        decode_export_events_member_v1(&bytes, actor).map_err(|error| error.to_string())?;
    assert_eq!(decoded.rows.len(), 1);
    let point = decoded.fork.ok_or("a Fork member has its Fork point")?;
    assert_eq!((point.parent, point.fork_seq), (root, 1));
    assert!(decoded.actor_owned);
    Ok(())
}

#[test]
fn another_entitys_and_subject_controlled_events_are_withheld_rows() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let other = EntityId::new();
    let root = owned_root(&mut host, actor, 1)?;
    append(&mut host, root, other, "note", vec![1])?;
    append(&mut host, root, other, "retention.marker.v1", vec![2])?;
    let admitted = ok(admit(
        &mut host,
        &commit(actor, "k-1", EVENTS),
        &admission(ExportLimitsV1::SERVED),
    ))?;
    let read = ok(page(&mut host, actor, admitted.export_id, None))?;
    assert_eq!(
        read.members[1].state,
        ArtifactRedactionStateV1::RedactedViews
    );
    assert_eq!(
        read.members[1].replay_claim,
        ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews
    );
    assert_eq!(
        read.replay_claim,
        ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews
    );
    let bytes = ok(member(&mut host, actor, admitted.export_id, 1))?;
    let decoded =
        decode_export_events_member_v1(&bytes, actor).map_err(|error| error.to_string())?;
    assert!(matches!(decoded.rows[0], ExportEventRowV1::Kept(_)));
    assert_eq!(
        decoded.rows[1..],
        [
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::OtherEntity),
            ExportEventRowV1::Withheld(ExportWithheldReasonV1::SubjectControlledType),
        ]
    );
    // The member's digest is the one its page lists.
    let content = read.members[1]
        .content
        .ok_or("a readable member has bytes")?;
    assert_eq!(content.digest, export_member_digest_v1(&bytes));
    assert_eq!(content.byte_size, u64::try_from(bytes.len())?);
    Ok(())
}

#[test]
fn a_frozen_timeline_is_evidence_missing_and_degrades_the_export() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let first = owned_root(&mut host, actor, 1)?;
    let second = owned_root(&mut host, actor, 1)?;
    let admission = admission(ExportLimitsV1::SERVED);
    let fresh = commit(actor, "k-1", EVENTS);
    let admitted = ok(admit(&mut host, &fresh, &admission))?;
    host.freeze_timeline_for_test(first);
    let read = ok(page(&mut host, actor, admitted.export_id, None))?;
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Degraded);
    assert_eq!(
        read.replay_claim,
        ErasureReplayClaimV1::UnverifiableArtifactsMissing
    );
    let frozen = read
        .members
        .iter()
        .find(|item| item.content.is_none())
        .ok_or("the frozen member withholds its bytes")?;
    assert_eq!(frozen.state, ArtifactRedactionStateV1::EvidenceMissing);
    assert_eq!(
        refusal(member(&mut host, actor, admitted.export_id, frozen.index)),
        "MemberDeleted"
    );
    // An exact retry on a frozen member is answered from the claim alone.
    assert_eq!(ok(admit(&mut host, &fresh, &admission))?, admitted);
    // A fresh export marks the frozen member unavailable at creation, so it
    // is `exported` with a weak claim, and only the readable member counts.
    let later = ok(admit(&mut host, &commit(actor, "k-2", EVENTS), &admission))?;
    let mut expected = vec![pinned(first, 1, false), pinned(second, 1, true)];
    expected.sort_by_key(|timeline| timeline.timeline_id);
    assert_eq!(later.claim.timelines, expected);
    assert_eq!(later.claim.produced_under_epochs, [NonZeroU64::MIN]);
    let read = ok(page(&mut host, actor, later.export_id, None))?;
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Exported);
    assert_eq!(
        read.replay_claim,
        ErasureReplayClaimV1::UnverifiableArtifactsMissing
    );
    Ok(())
}

/// P19: a member unavailable at creation is never read again, even when
/// its Timeline is readable.
#[test]
fn a_member_unavailable_at_creation_stays_unread() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1)?;
    let export_id = raw_claim(
        &mut host,
        &claim_of(actor, vec![pinned(root, 1, false)], Vec::new())?,
        "k-1",
    )?;
    let read = ok(page(&mut host, actor, export_id, None))?;
    assert_eq!(
        read.members[1].state,
        ArtifactRedactionStateV1::EvidenceMissing
    );
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Exported);
    Ok(())
}

/// A member with head 0 reads no Event and is an empty, readable member.
#[test]
fn an_empty_timeline_is_a_readable_member_without_rows() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    owned_root(&mut host, actor, 0)?;
    let admitted = ok(admit(
        &mut host,
        &commit(actor, "k-1", EVENTS),
        &admission(ExportLimitsV1::SERVED),
    ))?;
    assert!(admitted.claim.produced_under_epochs.is_empty());
    let bytes = ok(member(&mut host, actor, admitted.export_id, 1))?;
    let decoded =
        decode_export_events_member_v1(&bytes, actor).map_err(|error| error.to_string())?;
    assert!(decoded.rows.is_empty());
    // The `EXE1` of an owned root with head 0 is 46 bytes: the array head,
    // the magic, the version, two IDs, three nulls, the head, a null and an
    // empty array.
    assert_eq!(bytes.len(), 46);
    Ok(())
}

/// P30: the member count and the encoded total are refused at their bound
/// with the permanent `409` variant, and nothing is appended.
#[test]
fn the_member_count_and_the_encoded_total_refuse_past_their_bound() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    owned_root(&mut host, actor, 0)?;
    let one = ExportLimitsV1 {
        data_members: 1,
        bytes: 46,
        ..ExportLimitsV1::SERVED
    };
    let none = admission(ExportLimitsV1 {
        data_members: 0,
        ..one
    });
    assert_eq!(
        refusal(admit(&mut host, &commit(actor, "k-1", EVENTS), &none)),
        "Gateway(ExportBuildTooLarge { maximum: 0 })"
    );
    let short = admission(ExportLimitsV1 { bytes: 45, ..one });
    assert_eq!(
        refusal(admit(&mut host, &commit(actor, "k-1", EVENTS), &short)),
        "Gateway(ExportBuildTooLarge { maximum: 45 })"
    );
    assert!(!ok(export_timeline_recorded(&mut host))?);
    ok(admit(
        &mut host,
        &commit(actor, "k-1", EVENTS),
        &admission(one),
    ))?;
    Ok(())
}

/// P15: withheld Events cost their full stored size against
/// `export_read_bytes` though they encode small: payload, type and 64.
#[test]
fn withheld_events_count_against_the_read_bound() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let root = host
        .command_sender()?
        .create_owned_timeline("t", actor)?
        .id();
    for _ in 0..2 {
        append(&mut host, root, EntityId::new(), "note", vec![0; 100])?;
    }
    let limits = |read_bytes| {
        admission(ExportLimitsV1 {
            read_bytes,
            ..ExportLimitsV1::SERVED
        })
    };
    assert_eq!(
        refusal(admit(
            &mut host,
            &commit(actor, "k-1", EVENTS),
            &limits(335)
        )),
        "Gateway(ExportBuildTooLarge { maximum: 335 })"
    );
    ok(admit(
        &mut host,
        &commit(actor, "k-1", EVENTS),
        &limits(336),
    ))?;
    Ok(())
}

/// P30: a member whose encoding passes 8 MiB is the `export_bytes` refusal,
/// never the internal-failure arm, though its reads fit their bound.
#[test]
fn a_member_over_eight_mebibytes_is_refused_as_too_large() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let root = host
        .command_sender()?
        .create_owned_timeline("t", actor)?
        .id();
    for _ in 0..33 {
        append(&mut host, root, actor, "note", vec![1; 255 * 1024])?;
    }
    let limits = ExportLimitsV1 {
        read_bytes: u64::MAX,
        ..ExportLimitsV1::SERVED
    };
    assert_eq!(
        refusal(admit(
            &mut host,
            &commit(actor, "k-1", EVENTS),
            &admission(limits)
        )),
        "Gateway(ExportBuildTooLarge { maximum: 8388608 })"
    );
    Ok(())
}

/// The migration permit from the Local to the Air-Gapped profile.
fn migrate(host: ErasureExecutionHostV1) -> TestResult<ErasureExecutionHostV1> {
    let reference = |id: &str, digest: &str| -> TestResult<GatewayModeProfileRefV1> {
        Ok(GatewayModeProfileRefV1::try_new(id, digest_of(digest)?)?)
    };
    let permit = GatewayModeBindingHostV1::new().authorize_migration(
        reference("gateway-mode-local-v1", LOCAL_DIGEST)?,
        reference("gateway-mode-air-gapped-v1", AIR_GAPPED_DIGEST)?,
    )?;
    let mut host = host;
    host.gateway_mode_binding().migrate_mode(permit)?;
    Ok(test_attach_host(
        host,
        &test_binding(GatewayModeProfileIdV1::AirGapped, []),
    ))
}

/// Section 6: across a mode rotation the claim stores both epochs, sorted,
/// the read resolves them through the history, and more epochs than
/// `export_mode_profiles` are refused.
#[test]
fn a_mode_rotation_gives_two_sorted_epochs_under_their_bound() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1)?;
    let mut host = migrate(host)?;
    append(&mut host, root, actor, "note", vec![2])?;
    let limits = |mode_profiles| {
        admission(ExportLimitsV1 {
            mode_profiles,
            ..ExportLimitsV1::SERVED
        })
    };
    assert_eq!(
        refusal(admit(&mut host, &commit(actor, "k-1", EVENTS), &limits(1))),
        "Gateway(ExportBuildTooLarge { maximum: 1 })"
    );
    let admitted = ok(admit(&mut host, &commit(actor, "k-1", EVENTS), &limits(2)))?;
    let epochs: Vec<u64> = admitted
        .claim
        .produced_under_epochs
        .iter()
        .map(|epoch| epoch.get())
        .collect();
    assert_eq!(epochs, [1, 2]);
    assert_eq!(
        admitted.claim.mode_profile_digest,
        digest_of(AIR_GAPPED_DIGEST)?
    );
    let read = ok(page(&mut host, actor, admitted.export_id, None))?;
    let profiles: Vec<(String, u64)> = read
        .produced_under
        .iter()
        .map(|record| {
            (
                record.profile().profile_id().to_owned(),
                record.binding_epoch().get(),
            )
        })
        .collect();
    assert_eq!(
        profiles,
        [
            ("gateway-mode-local-v1".to_owned(), 1),
            ("gateway-mode-air-gapped-v1".to_owned(), 2)
        ]
    );
    assert_eq!(read.mode_profile.binding_epoch().get(), 2);
    Ok(())
}

/// P28: a build whose own deadline has passed is the retryable time-bound
/// answer, at admission and on a read, whether a chunk or a member check
/// finds it.
#[test]
fn a_passed_build_deadline_is_the_time_bound_answer() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 1)?;
    let expired = ExportLimitsV1 {
        build_budget: Duration::ZERO,
        ..ExportLimitsV1::SERVED
    };
    let deadline = "Gateway(EventReadTimeExceeded { maximum_micros: 0 })";
    assert_eq!(
        refusal(admit(
            &mut host,
            &commit(actor, "k-1", EVENTS),
            &admission(expired)
        )),
        deadline
    );
    let empty = EntityId::new();
    owned_root(&mut host, empty, 0)?;
    assert_eq!(
        refusal(admit(
            &mut host,
            &commit(empty, "k-1", EVENTS),
            &admission(expired)
        )),
        deadline
    );
    let export_id = raw_claim(
        &mut host,
        &claim_of(actor, vec![pinned(root, 1, true)], Vec::new())?,
        "k-2",
    )?;
    let read = ExportPageReadV1 {
        export_id,
        principal_id: PRINCIPAL,
        actor,
        cursor: None,
    };
    assert_eq!(
        refusal(read_subject_export_page(
            &mut host,
            &read,
            &expired,
            Instant::now()
        )),
        deadline
    );
    Ok(())
}

#[test]
fn the_deadline_passes_at_the_deadline_itself() -> TestResult {
    let now = Instant::now();
    let earlier = now
        .checked_sub(Duration::from_millis(1))
        .ok_or("an earlier instant")?;
    assert_eq!(
        export_deadline_check(now, now),
        Err(ExportBuildErrorV1::DeadlineExceeded)
    );
    assert_eq!(export_deadline_check(now, earlier), Ok(()));
    Ok(())
}

/// P33: eight new claims per Principal per minute, counted only after the
/// append; exact retries and refused requests are not counted.
#[test]
fn the_per_minute_quota_counts_only_committed_claims() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    owned_root(&mut host, actor, 0)?;
    let served = admission(ExportLimitsV1::SERVED);
    let refused = ExportAdmissionV1 {
        limits: ExportLimitsV1 {
            data_members: 0,
            ..ExportLimitsV1::SERVED
        },
        quota: Arc::clone(&served.quota),
        host_roots: served.host_roots.clone(),
    };
    let admission = served;
    let now = Instant::now();
    for key in 0..8 {
        let fresh = commit(actor, &format!("k-{key}"), EVENTS);
        assert!(
            commit_subject_export(&mut host, &commit(actor, "refused", EVENTS), &refused, now)
                .is_err()
        );
        ok(commit_subject_export(&mut host, &fresh, &admission, now))?;
        ok(commit_subject_export(&mut host, &fresh, &admission, now))?;
    }
    assert_eq!(
        refusal(commit_subject_export(
            &mut host,
            &commit(actor, "k-8", EVENTS),
            &admission,
            now
        )),
        "QuotaExceeded { retry_after: 60s }"
    );
    let later = now + Duration::from_secs(59);
    assert_eq!(
        refusal(commit_subject_export(
            &mut host,
            &commit(actor, "k-8", EVENTS),
            &admission,
            later
        )),
        "QuotaExceeded { retry_after: 1s }"
    );
    let next = now + Duration::from_mins(1);
    ok(commit_subject_export(
        &mut host,
        &commit(actor, "k-8", EVENTS),
        &admission,
        next,
    ))?;
    assert_eq!(exports_events(&mut host)?.len(), 9);
    Ok(())
}

/// P23: `exports_per_store` claims fill the Timeline for good.
#[test]
fn the_ceiling_refuses_a_claim_past_exports_per_store() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let admission = admission(ExportLimitsV1 {
        exports: 2,
        ..ExportLimitsV1::SERVED
    });
    ok(admit(&mut host, &commit(actor, "k-1", EVENTS), &admission))?;
    ok(admit(&mut host, &commit(actor, "k-2", EVENTS), &admission))?;
    assert_eq!(
        refusal(admit(&mut host, &commit(actor, "k-3", EVENTS), &admission)),
        "StoreFull"
    );
    // The ceiling is also the append's own bound.
    assert_eq!(refusal(require_export_headroom(&[], 0)), "StoreFull");
    Ok(())
}

/// Without P6 a request for revisions is refused before anything is read,
/// and an unbound store cannot name the binding of field 7.
#[test]
fn revisions_and_an_unbound_store_are_refused() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let served = admission(ExportLimitsV1::SERVED);
    assert_eq!(
        refusal(admit(&mut host, &commit(actor, "k-1", BOTH), &served)),
        "RevisionsUnavailable"
    );
    assert!(!ok(export_timeline_recorded(&mut host))?);
    let mut unbound = unbound_host()?;
    assert_eq!(
        refusal(admit(&mut unbound, &commit(actor, "k-1", EVENTS), &served)),
        "Store(ModeBindingStale)"
    );
    Ok(())
}

/// P34 step 5: before the first export, and for an Event that is no claim
/// or another caller's claim, every read is not-found.
#[test]
fn a_read_never_enumerates() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let unknown = EventId::new();
    assert_eq!(refusal(page(&mut host, actor, unknown, None)), "NotFound");
    let read = ExportMemberReadV1 {
        export_id: unknown,
        principal_id: PRINCIPAL,
        actor,
        index: 0,
    };
    assert_eq!(
        refusal(lookup_subject_export_member(&mut host, &read)),
        "NotFound"
    );
    let note = raw(&mut host, actor, "note", Vec::new())?.id;
    let admitted = ok(admit(
        &mut host,
        &commit(actor, "k-1", EVENTS),
        &admission(ExportLimitsV1::SERVED),
    ))?;
    for (export_id, reader, principal_id) in [
        (note, actor, PRINCIPAL),
        (unknown, actor, PRINCIPAL),
        (admitted.export_id, EntityId::new(), PRINCIPAL),
        (admitted.export_id, actor, [8; 16]),
    ] {
        let read = ExportPageReadV1 {
            export_id,
            principal_id,
            actor: reader,
            cursor: None,
        };
        let found =
            read_subject_export_page(&mut host, &read, &ExportLimitsV1::SERVED, Instant::now());
        assert_eq!(refusal(found), "NotFound");
    }
    // The member lookup answers the consent of a member within the export.
    let read = ExportMemberReadV1 {
        export_id: admitted.export_id,
        principal_id: PRINCIPAL,
        actor,
        index: 0,
    };
    assert_eq!(
        ok(lookup_subject_export_member(&mut host, &read))?,
        admitted.claim.consent_ref
    );
    let past = ExportMemberReadV1 { index: 1, ..read };
    assert_eq!(
        refusal(lookup_subject_export_member(&mut host, &past)),
        "NotFound"
    );
    assert_eq!(
        refusal(member(&mut host, actor, admitted.export_id, 1)),
        "Internal"
    );
    Ok(())
}

/// D8, P36: a cursor of another redaction generation is stale before its
/// index is checked; an index at the member count is out of range.
#[test]
fn a_cursor_is_bound_to_the_generation_and_the_member_count() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    owned_root(&mut host, actor, 0)?;
    let admitted = ok(admit(
        &mut host,
        &commit(actor, "k-1", EVENTS),
        &admission(ExportLimitsV1::SERVED),
    ))?;
    let cursor = |generation, next_index| {
        Some(SubjectExportCursorV1 {
            generation,
            next_index,
        })
    };
    assert_eq!(
        refusal(page(&mut host, actor, admitted.export_id, cursor(1, 9))),
        "StaleCursor"
    );
    assert_eq!(
        refusal(page(&mut host, actor, admitted.export_id, cursor(0, 2))),
        "CursorOutOfRange"
    );
    let read = ok(page(&mut host, actor, admitted.export_id, cursor(0, 1)))?;
    assert_eq!(
        (read.generation, read.members.len(), read.next),
        (0, 1, None)
    );
    assert_eq!(read.members[0].index, 1);
    Ok(())
}

/// P35, P45: a page holds at most 100 members and stops before its 65th
/// withheld entry; the next cursor continues it.
#[test]
fn a_page_stops_at_100_members_or_before_its_65th_withheld_entry() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let mut frozen: Vec<ExportClaimTimelineV1> = (0..70)
        .map(|_| pinned(TimelineId::new(), 1, false))
        .collect();
    frozen.sort_by_key(|timeline| timeline.timeline_id);
    let erased = |count: u64| -> Vec<ExportClaimRevisionV1> {
        (1..=count)
            .filter_map(NonZeroU64::new)
            .map(|revision| ExportClaimRevisionV1 {
                key: GatewayRevisionKeyV1::new(
                    GatewayRevisionKindV1::Preference,
                    [3; 16],
                    revision,
                ),
                available_at_creation: false,
            })
            .collect()
    };
    let withheld = raw_claim(&mut host, &claim_of(actor, frozen, erased(50))?, "k-1")?;
    let first = ok(page(&mut host, actor, withheld, None))?;
    assert_eq!((first.member_count, first.members.len()), (121, 65));
    assert_eq!(
        first.next,
        Some(SubjectExportCursorV1 {
            generation: 0,
            next_index: 65
        })
    );
    let second = ok(page(&mut host, actor, withheld, first.next))?;
    assert_eq!(
        (second.members.len(), second.members[0].index, second.next),
        (56, 65, None)
    );
    let structural = raw_claim(&mut host, &claim_of(actor, Vec::new(), erased(150))?, "k-2")?;
    let first = ok(page(&mut host, actor, structural, None))?;
    assert_eq!(
        (first.members.len(), first.next.map(|next| next.next_index)),
        (100, Some(100))
    );
    assert_eq!(
        first.members[1].state,
        ArtifactRedactionStateV1::StructuralOnly
    );
    let second = ok(page(&mut host, actor, structural, first.next))?;
    assert_eq!((second.members.len(), second.next), (51, None));
    Ok(())
}

/// P11, P17, P40: a pinned revision is `none` while stored and
/// `structural-only` once erased, which degrades the export; its member
/// is the `EXR1` record of its state.
#[test]
fn a_pinned_revision_is_rebuilt_from_its_current_state() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let id = EntityId::new().inner();
    let reference = raw_revision(
        &mut host,
        GatewayRevisionKindV1::Preference,
        id,
        actor,
        vec![1, 2],
    )?;
    let key = GatewayRevisionKeyV1::new(
        GatewayRevisionKindV1::Preference,
        id.to_bytes(),
        reference.revision,
    );
    let revision = ExportClaimRevisionV1 {
        key,
        available_at_creation: true,
    };
    let export_id = raw_claim(
        &mut host,
        &claim_of(actor, Vec::new(), vec![revision])?,
        "k-1",
    )?;
    let read = ok(page(&mut host, actor, export_id, None))?;
    assert_eq!(read.members[1].class, SubjectExportClassV1::Revisions);
    assert_eq!(read.members[1].state, ArtifactRedactionStateV1::None);
    assert_eq!(read.replay_claim, ErasureReplayClaimV1::Exact);
    let bytes = ok(member(&mut host, actor, export_id, 1))?;
    let present =
        decode_export_revision_member_v1(&bytes, actor).map_err(|error| error.to_string())?;
    let content = present.present.ok_or("a stored revision has content")?;
    assert_eq!(
        (content.content, content.mode.binding_epoch().get()),
        (vec![1, 2], 1)
    );
    erase(&mut host, GatewayRevisionKindV1::Preference, &reference)?;
    let read = ok(page(&mut host, actor, export_id, None))?;
    assert_eq!(
        read.members[1].state,
        ArtifactRedactionStateV1::StructuralOnly
    );
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Degraded);
    let bytes = ok(member(&mut host, actor, export_id, 1))?;
    let erased =
        decode_export_revision_member_v1(&bytes, actor).map_err(|error| error.to_string())?;
    assert!(erased.present.is_none());
    Ok(())
}

/// P32: every inconsistency a read can meet is the internal-failure arm,
/// a rebuild past a size bound included.
#[test]
fn a_store_inconsistent_with_the_pinned_cut_is_the_internal_failure_arm() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 2)?;
    let key =
        |revision| GatewayRevisionKeyV1::new(GatewayRevisionKindV1::OptionSpec, [4; 16], revision);
    let other = EntityId::new().inner();
    raw_revision(
        &mut host,
        GatewayRevisionKindV1::Preference,
        other,
        EntityId::new(),
        vec![3],
    )?;
    let foreign = GatewayRevisionKeyV1::new(
        GatewayRevisionKindV1::Preference,
        other.to_bytes(),
        NonZeroU64::MIN,
    );
    let cases = [
        claim_of(actor, vec![pinned(root, 3, true)], Vec::new())?,
        claim_of(
            actor,
            Vec::new(),
            vec![ExportClaimRevisionV1 {
                key: key(NonZeroU64::MIN),
                available_at_creation: true,
            }],
        )?,
        claim_of(
            actor,
            Vec::new(),
            vec![ExportClaimRevisionV1 {
                key: foreign,
                available_at_creation: true,
            }],
        )?,
        ExportClaimV1 {
            produced_under_epochs: vec![NonZeroU64::MIN.saturating_add(6)],
            ..claim_of(actor, Vec::new(), Vec::new())?
        },
        ExportClaimV1 {
            mode_profile_digest: [0; 32],
            ..claim_of(actor, Vec::new(), Vec::new())?
        },
    ];
    for (index, claim) in cases.iter().enumerate() {
        let export_id = raw_claim(&mut host, claim, &format!("k-{index}"))?;
        assert_eq!(
            refusal(page(&mut host, actor, export_id, None)),
            "Internal",
            "case {index}"
        );
    }
    Ok(())
}

/// P30, P32: a rebuild past a size bound is the internal-failure arm on a
/// read, because pinned bytes never grow.
#[test]
fn a_rebuild_past_a_size_bound_is_the_internal_failure_arm() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 2)?;
    let export_id = raw_claim(
        &mut host,
        &claim_of(actor, vec![pinned(root, 2, true)], Vec::new())?,
        "sized",
    )?;
    for limits in [
        ExportLimitsV1 {
            bytes: 1,
            ..ExportLimitsV1::SERVED
        },
        ExportLimitsV1 {
            read_bytes: 1,
            ..ExportLimitsV1::SERVED
        },
    ] {
        let read = ExportPageReadV1 {
            export_id,
            principal_id: PRINCIPAL,
            actor,
            cursor: None,
        };
        assert_eq!(
            refusal(read_subject_export_page(
                &mut host,
                &read,
                &limits,
                Instant::now()
            )),
            "Internal"
        );
        let index = ExportMemberReadV1 {
            export_id,
            principal_id: PRINCIPAL,
            actor,
            index: 1,
        };
        assert_eq!(
            refusal(build_subject_export_member(
                &mut host,
                &index,
                &limits,
                Instant::now()
            )),
            "Internal"
        );
    }
    let limits = ExportLimitsV1 {
        read_bytes: 1,
        ..ExportLimitsV1::SERVED
    };
    let revision = ExportClaimRevisionV1 {
        key: GatewayRevisionKeyV1::new(GatewayRevisionKindV1::OptionSpec, [4; 16], NonZeroU64::MIN),
        available_at_creation: false,
    };
    let erased = raw_claim(
        &mut host,
        &claim_of(actor, Vec::new(), vec![revision])?,
        "erased",
    )?;
    let read = ExportPageReadV1 {
        export_id: erased,
        principal_id: PRINCIPAL,
        actor,
        cursor: None,
    };
    assert_eq!(
        refusal(read_subject_export_page(
            &mut host,
            &read,
            &limits,
            Instant::now()
        )),
        "Internal"
    );
    Ok(())
}

/// P32 cause 1: a claim payload that does not decode is the internal arm
/// for the lookup, a retry and a read alike.
#[test]
fn an_undecodable_claim_is_the_internal_failure_arm() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let fresh = commit(actor, "k-1", EVENTS);
    let entity = export_claim_entity_v1(&fresh.claim_key);
    let export_id = raw(
        &mut host,
        entity,
        SUBJECT_EXPORT_REQUEST_EVENT_TYPE_V1,
        vec![0xf6],
    )?
    .id;
    assert_eq!(
        refusal(lookup_subject_export(&mut host, &fresh)),
        "Internal"
    );
    assert_eq!(
        refusal(admit(&mut host, &fresh, &admission(ExportLimitsV1::SERVED))),
        "Internal"
    );
    assert_eq!(refusal(page(&mut host, actor, export_id, None)), "Internal");
    Ok(())
}

/// P32 cause 4: a claim with no commit epoch (written while the store was
/// unbound) is the internal arm; the scan of a Timeline holding an Event
/// past its bounds is a store failure.
#[test]
fn a_claim_without_its_commit_epoch_and_an_unreadable_scan_fail() -> TestResult {
    let mut host = unbound_host()?;
    let actor = EntityId::new();
    let export_id = raw_claim(&mut host, &claim_of(actor, Vec::new(), Vec::new())?, "k-1")?;
    assert_eq!(refusal(page(&mut host, actor, export_id, None)), "Internal");
    raw(&mut host, actor, &"x".repeat(18), Vec::new())?;
    let scanned = refusal(lookup_subject_export(
        &mut host,
        &commit(actor, "k-2", EVENTS),
    ));
    assert!(scanned.starts_with("Store("), "{scanned}");
    Ok(())
}

/// Index 0 is the manifest: its bytes decode, carry no self row and hash
/// to the digest the page lists.
#[test]
fn member_zero_is_the_manifest_of_the_page() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    owned_root(&mut host, actor, 1)?;
    let admitted = ok(admit(
        &mut host,
        &commit(actor, "k-1", EVENTS),
        &admission(ExportLimitsV1::SERVED),
    ))?;
    let read = ok(page(&mut host, actor, admitted.export_id, None))?;
    let bytes = ok(member(&mut host, actor, admitted.export_id, 0))?;
    let manifest = decode_export_manifest_v1(&bytes).map_err(|error| error.to_string())?;
    assert_eq!(manifest.members.len(), 1);
    assert_eq!(manifest.export_id, admitted.export_id);
    assert_eq!(read.manifest.digest, export_manifest_digest_v1(&bytes));
    let item = read.members[0];
    assert_eq!(
        (item.index, item.class),
        (0, SubjectExportClassV1::ReproManifest)
    );
    assert_eq!(item.member_ref, export_manifest_ref_v1(admitted.export_id));
    assert_eq!(
        (item.state, item.replay_claim),
        (ArtifactRedactionStateV1::None, ErasureReplayClaimV1::Exact)
    );
    assert_eq!(read.lifecycle, SubjectExportLifecycleV1::Exported);
    Ok(())
}

/// The direct mapping of every build error at admission and on a read.
#[test]
fn every_build_error_maps_to_its_answer() {
    let limits = ExportLimitsV1 {
        build_budget: Duration::from_micros(7),
        ..ExportLimitsV1::SERVED
    };
    let cases = [
        (
            ExportBuildErrorV1::Host(ErasureHostErrorV1::RecoveryUnavailable),
            "Store(ErasureContainmentUnavailable)",
            "Store(ErasureContainmentUnavailable)",
        ),
        (ExportBuildErrorV1::Internal, "Internal", "Internal"),
        (
            ExportBuildErrorV1::TooLarge { maximum: 3 },
            "Gateway(ExportBuildTooLarge { maximum: 3 })",
            "Internal",
        ),
        (
            ExportBuildErrorV1::DeadlineExceeded,
            "Gateway(EventReadTimeExceeded { maximum_micros: 7 })",
            "Gateway(EventReadTimeExceeded { maximum_micros: 7 })",
        ),
        (
            ExportBuildErrorV1::Binding(GatewayModeBindingErrorV1::Unbound),
            "Store(ModeBindingStale)",
            "Store(ModeBindingStale)",
        ),
        (
            ExportBuildErrorV1::Binding(GatewayModeBindingErrorV1::Mismatch),
            "Store(ModeBindingStale)",
            "Store(ModeBindingStale)",
        ),
        (
            ExportBuildErrorV1::Binding(GatewayModeBindingErrorV1::Unavailable),
            UNAVAILABLE_BINDING,
            UNAVAILABLE_BINDING,
        ),
        (
            ExportBuildErrorV1::Binding(GatewayModeBindingErrorV1::InvalidRecord),
            UNAVAILABLE_BINDING,
            UNAVAILABLE_BINDING,
        ),
    ];
    for (error, admitted, read) in cases {
        assert_eq!(
            format!("{:?}", export_admission_failure(error, &limits)),
            admitted
        );
        assert_eq!(
            format!("{:?}", export_rebuild_failure(error, &limits)),
            read
        );
    }
    let reads = [
        (
            ExportReadErrorV1::Host(ErasureHostErrorV1::AccessFrozen),
            ExportBuildErrorV1::Host(ErasureHostErrorV1::AccessFrozen),
        ),
        (ExportReadErrorV1::Incomplete, ExportBuildErrorV1::Internal),
        (
            ExportReadErrorV1::ReadBytesExceeded,
            ExportBuildErrorV1::TooLarge { maximum: 8_388_608 },
        ),
        (
            ExportReadErrorV1::DeadlineExceeded,
            ExportBuildErrorV1::DeadlineExceeded,
        ),
    ];
    for (error, expected) in reads {
        assert_eq!(
            subject_export_read_error(error, &ExportLimitsV1::SERVED),
            expected
        );
    }
}

/// The served limits of ADR-142, pinned by literal, and the S1 chunk bounds
/// equal to the Gateway's `listEvents` constants.
#[test]
fn the_served_limits_are_the_adr_values() {
    let served = ExportLimitsV1::SERVED;
    assert_eq!(served.data_members, 1_023);
    assert_eq!(served.bytes, 8_388_608);
    assert_eq!(served.read_bytes, 8_388_608);
    assert_eq!(served.mode_profiles, 64);
    assert_eq!(served.exports, 1_024);
    assert_eq!(served.per_minute, 8);
    assert_eq!(served.build_budget, Duration::from_secs(2));
    assert_eq!(served.export_budget_micros(), 2_000_000);
    // `export_bytes` never exceeds `export_member_bytes`.
    assert_eq!(served.bytes.min(MAX_EXPORT_MEMBER_BYTES_V1), served.bytes);
    assert_eq!(SCAN_TOTAL_BYTES, 33_554_432);
    assert_eq!(EXPORT_QUOTA_WINDOW, Duration::from_mins(1));
    assert_eq!((EXPORT_PAGE_ITEMS, EXPORT_WITHHELD_MEMBERS), (100, 64));
    let bounds = export_scan_bounds();
    assert_eq!(bounds.max_payload_bytes(), 32_768);
    assert_eq!(bounds.max_event_type_bytes(), 17);
    assert_eq!(bounds.max_fork_depth(), 0);
    assert_eq!(bounds.max_total_bytes(), 33_554_432);
    assert_eq!(crate::MAX_EVENT_PAYLOAD_BYTES, 262_144);
    assert_eq!(crate::MAX_EVENT_TYPE_BYTES, 65_536);
    assert_eq!(crate::MAX_FORK_DEPTH, 64);
    assert_eq!(crate::MAX_EVENTS_READ_TIME_MICROS, 5_000_000);
    assert_eq!(EXPORT_READ_CHUNK_EVENTS_V1, 256);
    assert_eq!((EXPORT_EPOCH_CHUNK, EXPORT_EPOCH_SPAN), (256, 255));
}

/// P28 step 7.5: the commit-epoch lookups check the build's deadline after
/// every 256 lookups, so an overrun is at most one chunk.
#[test]
fn the_epoch_lookups_check_the_deadline_after_every_chunk() -> TestResult {
    let mut host = host()?;
    let actor = EntityId::new();
    let root = owned_root(&mut host, actor, 0)?;
    for byte in 0..257_u16 {
        append(&mut host, root, actor, "note", byte.to_be_bytes().to_vec())?;
    }
    let meta = host.read_sender()?.timeline(root)?.ok_or("the root")?.meta;
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let calls = std::cell::Cell::new(0);
    let clock = || {
        calls.set(calls.get() + 1);
        now
    };
    let binding: &dyn GatewayModeBindingPortV1 = host.gateway_mode_binding();
    for (local_head, checks) in [(0, 0), (256, 1), (257, 2)] {
        calls.set(0);
        let timeline = ExportCutTimelineV1 {
            meta: meta.clone(),
            local_head,
        };
        let mut epochs = BTreeSet::new();
        let looked_up = export_timeline_epochs(binding, &timeline, &mut epochs, (deadline, &clock));
        assert_eq!(looked_up, Ok(()));
        assert_eq!(calls.get(), checks, "head {local_head}");
        assert_eq!(epochs.len(), usize::from(local_head > 0));
    }
    // A clock at the deadline stops the lookups after the first chunk.
    let timeline = ExportCutTimelineV1 {
        meta,
        local_head: 257,
    };
    let late = || deadline;
    let mut epochs = BTreeSet::new();
    let stopped = export_timeline_epochs(binding, &timeline, &mut epochs, (deadline, &late));
    assert_eq!(stopped, Err(ExportBuildErrorV1::DeadlineExceeded));
    Ok(())
}

/// A bound `SQLite` host in `directory`, and its store path.
fn sqlite_host(directory: &tempfile::TempDir) -> TestResult<(ErasureExecutionHostV1, String)> {
    let path = directory
        .path()
        .join("exports.db")
        .to_str()
        .ok_or("temporary path is not UTF-8")?
        .to_owned();
    let mut host = ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Sqlite { path: path.clone() },
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    drop(test_bound_host(&mut host, GatewayModeProfileIdV1::Local));
    Ok((host, path))
}

/// A binding port whose every call fails with one error, as a store that
/// cannot read its binding tables answers.
struct FailingBindingV1(GatewayModeBindingErrorV1);

impl GatewayModeBindingPortV1 for FailingBindingV1 {
    fn bind_empty_store_mode(
        &mut self,
        _permit: pos_core::GatewayModeBindPermitV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        Err(self.0)
    }

    fn attach_mode_binding(
        &mut self,
        _expected: &GatewayModeProfileRefV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        Err(self.0)
    }

    fn rotate_mode(
        &mut self,
        _permit: pos_core::GatewayModeRotationPermitV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        Err(self.0)
    }

    fn migrate_mode(
        &mut self,
        _permit: pos_core::GatewayModeMigrationPermitV1,
    ) -> Result<GatewayModeBindingRecordV1, GatewayModeBindingErrorV1> {
        Err(self.0)
    }

    fn load_mode_binding(
        &self,
    ) -> Result<Option<GatewayModeBindingRecordV1>, GatewayModeBindingErrorV1> {
        Err(self.0)
    }

    fn load_mode_binding_history(
        &self,
    ) -> Result<Vec<GatewayModeBindingHistoryEntryV1>, GatewayModeBindingErrorV1> {
        Err(self.0)
    }

    fn load_commit_epoch(
        &self,
        _timeline: TimelineId,
        _local_seq: Seq,
    ) -> Result<Option<NonZeroU64>, GatewayModeBindingErrorV1> {
        Err(self.0)
    }
}

/// A fault-injected binding port is a store failure on every binding
/// lookup, never the internal-failure arm nor a missing epoch: an unbound
/// store is stale, an unreadable one unavailable.
#[test]
fn a_failing_binding_port_is_a_store_failure() -> TestResult {
    let mut host = host()?;
    let meta = host
        .command_sender()?
        .create_owned_timeline("t", EntityId::new())?
        .meta;
    let timeline = ExportCutTimelineV1 {
        meta,
        local_head: 1,
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    for (error, expected) in [
        (
            GatewayModeBindingErrorV1::Unbound,
            "Store(ModeBindingStale)",
        ),
        (GatewayModeBindingErrorV1::Unavailable, UNAVAILABLE_BINDING),
    ] {
        let port = FailingBindingV1(error);
        let mut epochs = BTreeSet::new();
        let lookup =
            export_timeline_epochs(&port, &timeline, &mut epochs, (deadline, &Instant::now));
        assert_eq!(lookup, Err(ExportBuildErrorV1::Binding(error)));
        let answers = [
            refusal(export_binding_digest(&port)),
            refusal(export_produced_under(&port, &[NonZeroU64::MIN])),
            refusal(export_claim_binding(&port, Seq::from_u64(1), [0; 32])),
        ];
        assert_eq!(answers, [expected; 3]);
    }
    Ok(())
}

/// ADR-142 Known gaps: an export of about 8 MiB of reads fits its 2-second
/// build budget on the `SQLite` store, with the served limits.
#[test]
fn an_export_of_eight_mebibytes_fits_its_build_budget() -> TestResult {
    let directory = tempfile::tempdir()?;
    let (mut host, _) = sqlite_host(&directory)?;
    let actor = EntityId::new();
    let root = host
        .command_sender()?
        .create_owned_timeline("t", actor)?
        .id();
    for _ in 0..31 {
        append(&mut host, root, actor, "note", vec![1; 256 * 1024])?;
    }
    let started = Instant::now();
    let admitted = ok(admit(
        &mut host,
        &commit(actor, "k-1", EVENTS),
        &admission(ExportLimitsV1::SERVED),
    ))?;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(admitted.claim.timelines, [pinned(root, 31, true)]);
    ok(page(&mut host, actor, admitted.export_id, None))?;
    Ok(())
}
