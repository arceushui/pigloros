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

fn plaintext_twin(policy: &ConsentGrantPolicyV1) -> ConsentGrantedV1 {
    ConsentGrantedV1 {
        subject_id: policy.subject_id,
        grantee_id: policy.grantee_id,
        purpose: "twin".to_owned(),
        modalities: policy.modalities,
        min_geo_resolution: policy.min_geo_resolution,
        fork_permitted: policy.fork_permitted,
        export_permitted: policy.export_permitted,
        retention_days: policy.retention_days,
        expiry_secs: policy.expiry_secs,
        grant_seq: policy.grant_seq,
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
    Ok(Event {
        id: EventId::new(),
        entity: policy.subject_id,
        event_type: Kind::new(EVENT_TYPE_CONSENT_REVOKED_V1),
        payload: revocation.encode()?,
        wall_time: WallTime::from_micros(1),
        seq: Seq::from_u64(fence_seq),
        causation_id: None,
        correlation_id: None,
        schema_version: SchemaVersion::V1,
        signature: None,
        signature_identity: None,
        origin: None,
        payload_hash: Hash::from_bytes([0; 32]),
    })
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
fn the_policy_form_restores_the_session_of_the_plaintext_form() -> TestResult {
    let authority = ConsentAuthority::new(ConsentAuthorityOriginV1::Unshared);
    let timeline = TimelineId::new();
    let policy = policy();
    let twin = plaintext_twin(&policy);
    let from_plaintext = authority.record_grant_on_timeline(timeline, &twin);
    restore_grant(&authority, timeline, policy)?;
    let from_policy = session_token(&authority, timeline, policy.subject_id)?;
    assert_eq!(from_policy, from_plaintext);
    let valid = authority.validate_on_timeline(timeline, &from_policy, 0, 0);
    assert_eq!(valid, Ok(()));

    let narrower = ConsentGrantPolicyV1 {
        modalities: MODALITY_LOCATION,
        ..policy
    };
    restore_grant(&authority, timeline, narrower)?;
    let other = session_token(&authority, timeline, policy.subject_id)?;
    assert_ne!(other, from_plaintext);
    Ok(())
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
