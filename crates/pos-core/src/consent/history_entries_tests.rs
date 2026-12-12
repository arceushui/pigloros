use super::*;
use crate::{
    clock::{Seq, WallTime},
    crypto::Hash,
    event::{Event, Kind, SchemaVersion},
    ids::EventId,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn policy() -> ConsentGrantPolicyV1 {
    ConsentGrantPolicyV1 {
        subject_id: EntityId::new(),
        grantee_id: EntityId::new(),
        purpose_digest: [9; 32],
        modalities: MODALITY_LOCATION | MODALITY_PERSONA,
        min_geo_resolution: 1,
        fork_permitted: true,
        export_permitted: false,
        retention_days: 30,
        expiry_secs: 0,
        grant_seq: 7,
    }
}

fn event(event_type: &str, entity: EntityId, payload: CanonicalBytes, seq: u64) -> Event {
    Event {
        id: EventId::new(),
        entity,
        event_type: Kind::new(event_type),
        payload,
        wall_time: WallTime::from_micros(1),
        seq: Seq::from_u64(seq),
        causation_id: None,
        correlation_id: None,
        schema_version: SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: Hash::from_bytes([0; 32]),
    }
}

fn revocation_event(
    policy: &ConsentGrantPolicyV1,
    fence_seq: u64,
) -> Result<Event, ConsentCodecError> {
    let revocation = ConsentRevokedV1 {
        subject_id: policy.subject_id,
        grantee_id: policy.grantee_id,
        grant_seq: policy.grant_seq,
        fence_seq,
    };
    Ok(event(
        EVENT_TYPE_CONSENT_REVOKED_V1,
        policy.subject_id,
        revocation.encode()?,
        fence_seq,
    ))
}

fn restore_grant(
    authority: &ConsentAuthority,
    timeline: TimelineId,
    policy: ConsentGrantPolicyV1,
) -> Result<(), ConsentCodecError> {
    let entries = [ConsentHistoryEntry::Grant(policy)];
    authority.restore_from_history_entries(timeline, &entries)
}

fn session_token(
    authority: &ConsentAuthority,
    timeline: TimelineId,
    subject: EntityId,
) -> Result<ConsentCapabilityToken, ConsentError> {
    let kind = Kind::new("world.observation.v1");
    authority.check_consent(timeline, subject, &kind, 0, 0)
}

#[test]
fn the_policy_form_records_a_session_for_its_clear_fields() {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    let token = authority.record_grant_on_timeline(timeline, &policy);
    let valid = authority.validate_on_timeline(timeline, &token, 0, 0);
    assert_eq!(valid, Ok(()));
    assert_eq!(token.grant_seq(), policy.grant_seq);

    let narrower = ConsentGrantPolicyV1 {
        modalities: MODALITY_LOCATION,
        ..policy
    };
    let other = authority.record_grant_on_timeline(timeline, &narrower);
    assert_ne!(other, token);
}

#[test]
fn a_policy_outside_the_grant_bounds_is_refused_and_restores_nothing() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let valid = policy();
    let nil = EntityId::from_ulid(ulid::Ulid::nil());
    let invalid = [
        ConsentGrantPolicyV1 {
            subject_id: nil,
            ..valid
        },
        ConsentGrantPolicyV1 {
            grantee_id: nil,
            ..valid
        },
        ConsentGrantPolicyV1 {
            modalities: 0x10,
            ..valid
        },
        ConsentGrantPolicyV1 {
            min_geo_resolution: 2,
            ..valid
        },
        ConsentGrantPolicyV1 {
            grant_seq: 0,
            ..valid
        },
    ];
    for bad in invalid {
        let refused = restore_grant(&authority, timeline, bad);
        assert_eq!(refused, Err(ConsentCodecError::FieldOutOfBounds));
        let none = session_token(&authority, timeline, bad.subject_id);
        assert_eq!(none, Err(ConsentError::NoConsent));
    }
    restore_grant(&authority, timeline, valid)?;
    assert!(session_token(&authority, timeline, valid.subject_id).is_ok());
    Ok(())
}

#[test]
fn entries_restore_a_verified_grant_and_apply_a_revocation_event() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    restore_grant(&authority, timeline, policy)?;
    let token = session_token(&authority, timeline, policy.subject_id)?;
    let valid = authority.validate_on_timeline(timeline, &token, 100, 0);
    assert_eq!(valid, Ok(()));

    let revocation = revocation_event(&policy, 9)?;
    let entries = [
        ConsentHistoryEntry::Grant(policy),
        ConsentHistoryEntry::Event(&revocation),
    ];
    authority.restore_from_history_entries(timeline, &entries)?;
    let revoked = authority.validate_on_timeline(timeline, &token, 100, 0);
    assert_eq!(revoked, Err(ConsentError::Revoked));
    let fenced = session_token(&authority, timeline, policy.subject_id)?;
    let before_fence = authority.validate_on_timeline(timeline, &fenced, 8, 0);
    assert_eq!(before_fence, Ok(()));
    let at_fence = authority.validate_on_timeline(timeline, &fenced, 9, 0);
    assert_eq!(at_fence, Err(ConsentError::Revoked));
    Ok(())
}

#[test]
fn an_unmatched_revocation_leaves_the_restored_sessions_unchanged() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    restore_grant(&authority, timeline, policy)?;
    let token = session_token(&authority, timeline, policy.subject_id)?;

    let stranger = ConsentGrantPolicyV1 {
        grant_seq: 8,
        ..policy
    };
    let revocation = revocation_event(&stranger, 9)?;
    let entries = [
        ConsentHistoryEntry::Grant(policy),
        ConsentHistoryEntry::Event(&revocation),
    ];
    let refused = authority.restore_from_history_entries(timeline, &entries);
    assert_eq!(refused, Err(ConsentCodecError::UnmatchedRevocation));
    let valid = authority.validate_on_timeline(timeline, &token, 100, 0);
    assert_eq!(valid, Ok(()));
    Ok(())
}

#[test]
fn entries_replace_only_the_restored_timeline() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let restored = TimelineId::new();
    let untouched = TimelineId::new();
    let policy = policy();
    restore_grant(&authority, restored, policy)?;
    restore_grant(&authority, untouched, policy)?;
    authority.restore_from_history_entries(restored, &[])?;
    let cleared = session_token(&authority, restored, policy.subject_id);
    assert_eq!(cleared, Err(ConsentError::NoConsent));
    let kept = session_token(&authority, untouched, policy.subject_id);
    assert!(kept.is_ok());
    Ok(())
}

#[test]
fn the_history_limit_applies_to_entries() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let count = MAX_CONSENT_HISTORY_EVENTS + 1;
    let grant = ConsentHistoryEntry::Grant(policy());
    let entries = vec![grant; count];
    let refused = authority.restore_from_history_entries(timeline, &entries);
    assert_eq!(refused, Err(ConsentCodecError::HistoryTooLong { count }));
    authority.restore_from_history_entries(timeline, &entries[1..])?;
    Ok(())
}

#[test]
fn a_grant_event_handed_over_undecoded_is_refused() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    restore_grant(&authority, timeline, policy)?;
    let token = session_token(&authority, timeline, policy.subject_id)?;
    let grant = event(
        EVENT_TYPE_CONSENT_GRANTED_V1,
        policy.subject_id,
        CanonicalBytes::from_static(b"payload"),
        policy.grant_seq,
    );
    let entries = [ConsentHistoryEntry::Event(&grant)];
    let refused = authority.restore_from_history_entries(timeline, &entries);
    assert_eq!(refused, Err(ConsentCodecError::WrongVersion));
    let valid = authority.validate_on_timeline(timeline, &token, 100, 0);
    assert_eq!(valid, Ok(()));
    Ok(())
}

#[test]
fn revocation_events_must_decode_and_name_their_own_coordinates() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    restore_grant(&authority, timeline, policy)?;
    let token = session_token(&authority, timeline, policy.subject_id)?;
    let malformed = event(
        EVENT_TYPE_CONSENT_REVOKED_V1,
        policy.subject_id,
        CanonicalBytes::from_static(b"malformed"),
        9,
    );
    let entries = [ConsentHistoryEntry::Event(&malformed)];
    let refused = authority.restore_from_history_entries(timeline, &entries);
    assert_eq!(refused, Err(ConsentCodecError::CborError));

    let mut shifted = revocation_event(&policy, 9)?;
    shifted.seq = Seq::from_u64(10);
    let entries = [
        ConsentHistoryEntry::Grant(policy),
        ConsentHistoryEntry::Event(&shifted),
    ];
    let refused = authority.restore_from_history_entries(timeline, &entries);
    assert_eq!(refused, Err(ConsentCodecError::HistoryCoordinateMismatch));

    let mut foreign = revocation_event(&policy, 9)?;
    foreign.entity = EntityId::new();
    let entries = [
        ConsentHistoryEntry::Grant(policy),
        ConsentHistoryEntry::Event(&foreign),
    ];
    let refused = authority.restore_from_history_entries(timeline, &entries);
    assert_eq!(refused, Err(ConsentCodecError::HistoryCoordinateMismatch));
    let unfenced = authority.validate_on_timeline(timeline, &token, 100, 0);
    assert_eq!(unfenced, Ok(()));

    let aligned = revocation_event(&policy, 9)?;
    let entries = [
        ConsentHistoryEntry::Grant(policy),
        ConsentHistoryEntry::Event(&aligned),
    ];
    authority.restore_from_history_entries(timeline, &entries)?;
    let fenced = authority.validate_on_timeline(timeline, &token, 100, 0);
    assert_eq!(fenced, Err(ConsentError::Revoked));
    Ok(())
}

#[test]
fn events_outside_the_consent_namespace_are_ignored() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    let other = event(
        "world.observation.v1",
        policy.subject_id,
        CanonicalBytes::from_static(b"ignored"),
        1,
    );
    let entries = [
        ConsentHistoryEntry::Grant(policy),
        ConsentHistoryEntry::Event(&other),
    ];
    authority.restore_from_history_entries(timeline, &entries)?;
    session_token(&authority, timeline, policy.subject_id)?;

    let consent_kind = event(
        "consent.unknown.v1",
        policy.subject_id,
        CanonicalBytes::from_static(b"refused"),
        1,
    );
    let entries = [ConsentHistoryEntry::Event(&consent_kind)];
    let refused = authority.restore_from_history_entries(timeline, &entries);
    assert_eq!(refused, Err(ConsentCodecError::WrongVersion));
    Ok(())
}

fn reserved_at(policy: &ConsentGrantPolicyV1, fence_seq: u64) -> ConsentRevokedV1 {
    ConsentRevokedV1 {
        subject_id: policy.subject_id,
        grantee_id: policy.grantee_id,
        grant_seq: policy.grant_seq,
        fence_seq,
    }
}

#[test]
fn restore_reserving_fences_the_restored_session_at_the_reserved_fence() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    let entries = [ConsentHistoryEntry::Grant(policy)];
    authority.restore_reserving(timeline, &entries, Some(&reserved_at(&policy, 6)))?;
    let token = session_token(&authority, timeline, policy.subject_id)?;
    assert_eq!(
        authority.validate_on_timeline(timeline, &token, 5, 0),
        Ok(())
    );
    assert_eq!(
        authority.validate_on_timeline(timeline, &token, 6, 0),
        Err(ConsentError::Revoked)
    );
    let lower = authority.begin_revocation_on_timeline(timeline, &reserved_at(&policy, 5))?;
    assert!(lower.abort_durable());
    Ok(())
}

#[test]
fn restore_reserving_keeps_a_lower_fence_from_the_history() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    let revocation = revocation_event(&policy, 3)?;
    let entries = [
        ConsentHistoryEntry::Grant(policy),
        ConsentHistoryEntry::Event(&revocation),
    ];
    authority.restore_reserving(timeline, &entries, Some(&reserved_at(&policy, 6)))?;
    let token = session_token(&authority, timeline, policy.subject_id)?;
    assert_eq!(
        authority.validate_on_timeline(timeline, &token, 2, 0),
        Ok(())
    );
    assert_eq!(
        authority.validate_on_timeline(timeline, &token, 4, 0),
        Err(ConsentError::Revoked)
    );
    Ok(())
}

#[test]
fn restore_reserving_ignores_a_reservation_for_an_absent_grant() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    let entries = [ConsentHistoryEntry::Grant(policy)];
    let stranger = ConsentGrantPolicyV1 {
        grant_seq: 8,
        ..policy
    };
    authority.restore_reserving(timeline, &entries, Some(&reserved_at(&stranger, 6)))?;
    let token = session_token(&authority, timeline, policy.subject_id)?;
    assert_eq!(
        authority.validate_on_timeline(timeline, &token, 100, 0),
        Ok(())
    );
    Ok(())
}

fn lowest_fence(sessions: &ActiveConsentSessions) -> Option<u64> {
    sessions.values().map(|active| active.token.fence_seq).min()
}

#[test]
fn fence_if_present_fences_only_the_named_grant() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    restore_grant(&authority, timeline, policy)?;
    let mut sessions = authority.active.lock().map_err(|_| "poisoned")?.clone();
    let stranger = ConsentGrantPolicyV1 {
        grant_seq: 8,
        ..policy
    };
    fence_if_present(&mut sessions, timeline, &reserved_at(&stranger, 3));
    assert_eq!(lowest_fence(&sessions), Some(u64::MAX));
    fence_if_present(&mut sessions, timeline, &reserved_at(&policy, 6));
    assert_eq!(lowest_fence(&sessions), Some(6));
    Ok(())
}

fn replaced_under_reservation() -> Result<
    (
        ConsentAuthority,
        TimelineId,
        ConsentGrantPolicyV1,
        ConsentRevocationReservation,
    ),
    Box<dyn std::error::Error>,
> {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    restore_grant(&authority, timeline, policy)?;
    let reservation = authority.begin_revocation_on_timeline(timeline, &reserved_at(&policy, 7))?;
    let entries = [ConsentHistoryEntry::Grant(policy)];
    authority.restore_reserving(timeline, &entries, Some(&reserved_at(&policy, 6)))?;
    Ok((authority, timeline, policy, reservation))
}

#[test]
fn a_resynced_reservation_never_rolls_back_the_replaced_session() -> TestResult {
    let (authority, timeline, policy, mut reservation) = replaced_under_reservation()?;
    reservation.release_resynced();
    assert!(!reservation.abort_durable());
    let token = session_token(&authority, timeline, policy.subject_id)?;
    assert_eq!(
        authority.validate_on_timeline(timeline, &token, 5, 0),
        Ok(())
    );
    assert_eq!(
        authority.validate_on_timeline(timeline, &token, 6, 0),
        Err(ConsentError::Revoked)
    );
    Ok(())
}

#[test]
fn an_unreleased_reservation_rolls_back_the_replaced_session_with_an_equal_fence() -> TestResult {
    let (authority, timeline, policy, reservation) = replaced_under_reservation()?;
    assert!(reservation.abort_durable());
    let token = session_token(&authority, timeline, policy.subject_id)?;
    assert_eq!(
        authority.validate_on_timeline(timeline, &token, 6, 0),
        Ok(())
    );
    Ok(())
}
