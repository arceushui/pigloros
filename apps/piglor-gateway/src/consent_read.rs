//! The verified read of a consent Timeline's history.
//!
//! A grant is trusted only after its Event verifies against the registered
//! owner signing identity, including its retained historical keys. The
//! authority then receives the clear policy alone; the purpose is never read.

use pos_core::{
    store::SeqRange, ConsentCodecError, ConsentGrantPolicyV1, ConsentHistoryEntry, CoreError,
    Event, KeyIdentityV1, KeyRecordV1, KeyRegistryStateV1, KeyRoleV1, PublicKey,
    EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_crypto::consent_grant::ConsentGrantPayloadV1;
use pos_store::{TimelineSignedRangeClaimV1, TimelineSignedRangeReportV1};

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub mod fixtures;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

const OWNER_SIGNING_OWNER_ID: &str = "piglor-owner";
const OWNER_SIGNING_ROLE: KeyRoleV1 = KeyRoleV1::TimelineIntegritySigning;

type Anchors = [(KeyIdentityV1, PublicKey)];
type RangeResult = Result<TimelineSignedRangeReportV1, CoreError>;
type RangeVerifier<'a> = dyn FnMut(SeqRange, &[Event], &Anchors) -> RangeResult + 'a;

/// One committed Event of a consent Timeline after the verified read.
#[derive(Clone, Debug)]
pub enum ConsentHistoryItem {
    /// A grant whose Event verified, with its structurally decoded policy.
    Grant(Event, ConsentGrantPolicyV1),
    /// Any other Event, which the authority decodes itself.
    Other(Event),
}

impl ConsentHistoryItem {
    /// The committed Event of the item.
    pub(crate) const fn event(&self) -> &Event {
        match self {
            Self::Grant(event, _) | Self::Other(event) => event,
        }
    }

    /// The Event and clear policy of a verified grant.
    pub(crate) const fn grant(&self) -> Option<(&Event, &ConsentGrantPolicyV1)> {
        match self {
            Self::Grant(event, policy) => Some((event, policy)),
            Self::Other(_) => None,
        }
    }
}

/// Classify `events` in Timeline Order and verify every grant of the current
/// encoding against the owner signing identities of `registry`.
///
/// # Errors
/// Returns the verifier's error, or `SignatureVerificationFailed` when the
/// registry has no matching anchor, a grant does not verify, or an Event of the
/// grant type does not decode as an encrypted grant.
pub(crate) fn verified_history<V>(
    events: Vec<Event>,
    registry: Option<&KeyRegistryStateV1>,
    mut verify: V,
) -> Result<Vec<ConsentHistoryItem>, CoreError>
where
    V: FnMut(SeqRange, &[Event], &Anchors) -> RangeResult,
{
    let anchors = registry.map(owner_anchors).unwrap_or_default();
    events
        .into_iter()
        .map(|event| classify(event, &anchors, &mut verify))
        .collect()
}

/// Pair each item with the entry the authority restores, requiring every
/// grant's policy to name its Event's subject and logical and origin sequence.
///
/// # Errors
/// Returns `HistoryCoordinateMismatch` for a grant that names other
/// coordinates than its Event.
pub(crate) fn history_entries(
    items: &[ConsentHistoryItem],
) -> Result<Vec<ConsentHistoryEntry<'_>>, ConsentCodecError> {
    items.iter().map(entry_of).collect()
}

fn classify(
    event: Event,
    anchors: &Anchors,
    verify: &mut RangeVerifier<'_>,
) -> Result<ConsentHistoryItem, CoreError> {
    let Some(grant) = grant_of(&event)? else {
        return Ok(ConsentHistoryItem::Other(event));
    };
    verified_grant(event, &grant, anchors, verify)
}

fn verified_grant(
    event: Event,
    grant: &ConsentGrantPayloadV1,
    anchors: &Anchors,
    verify: &mut RangeVerifier<'_>,
) -> Result<ConsentHistoryItem, CoreError> {
    require_verified(&event, anchors, verify)?;
    Ok(ConsentHistoryItem::Grant(event, *grant.policy()))
}

fn grant_of(event: &Event) -> Result<Option<ConsentGrantPayloadV1>, CoreError> {
    if event.event_type.as_str() != EVENT_TYPE_CONSENT_GRANTED_V1 {
        return Ok(None);
    }
    let payload = event.payload.as_slice();
    ConsentGrantPayloadV1::from_bytes(payload)
        .map(Some)
        .map_err(|_| CoreError::SignatureVerificationFailed)
}

fn require_verified(
    event: &Event,
    anchors: &Anchors,
    verify: &mut RangeVerifier<'_>,
) -> Result<(), CoreError> {
    let range = SeqRange::bounded(event.seq, event.seq);
    let report = verify(range, std::slice::from_ref(event), anchors)?;
    let accepted = matches!(
        report.range_claim(),
        TimelineSignedRangeClaimV1::ContiguousOnly
            | TimelineSignedRangeClaimV1::CompleteBounded
            | TimelineSignedRangeClaimV1::CompleteThroughHead
    );
    if accepted {
        Ok(())
    } else {
        Err(CoreError::SignatureVerificationFailed)
    }
}

fn owner_anchors(registry: &KeyRegistryStateV1) -> Vec<(KeyIdentityV1, PublicKey)> {
    registry.key_records().filter_map(owner_anchor).collect()
}

fn owner_anchor(record: KeyRecordV1) -> Option<(KeyIdentityV1, PublicKey)> {
    let key = record.public_verification_key?;
    let identity = record.identity;
    is_owner_signing(identity).then_some((identity, key))
}

fn is_owner_signing(identity: KeyIdentityV1) -> bool {
    (identity.owner_id.as_str(), identity.role) == (OWNER_SIGNING_OWNER_ID, OWNER_SIGNING_ROLE)
}

fn entry_of(item: &ConsentHistoryItem) -> Result<ConsentHistoryEntry<'_>, ConsentCodecError> {
    match item {
        ConsentHistoryItem::Other(event) => Ok(ConsentHistoryEntry::Event(event)),
        ConsentHistoryItem::Grant(event, policy) => {
            if grant_matches(event, policy) {
                Ok(ConsentHistoryEntry::Grant(*policy))
            } else {
                Err(ConsentCodecError::HistoryCoordinateMismatch)
            }
        }
    }
}

fn grant_matches(event: &Event, policy: &ConsentGrantPolicyV1) -> bool {
    let origin = event.origin.map(|o| o.origin_logical_seq.as_u64());
    event.entity == policy.subject_id
        && event.seq.as_u64() == policy.grant_seq
        && origin == Some(policy.grant_seq)
}
