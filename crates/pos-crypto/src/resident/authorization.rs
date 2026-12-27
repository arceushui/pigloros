//! The digests under which a key registry records that a person key is
//! destroyed, when the deletion log or the loss of the key is the reason.

use pos_core::{EntityId, Hash, ResidentRoleV1};

use super::key_file::{unnumbered_entry, ResidentDeletionV1, ResidentLogEntryV1};
use super::{domain_hash, encoded};

const LOG_ENTRY_DOMAIN: &str = "PiglorOS.ResidentLogEntryAuthorization.v1";
const LOST_KEY_DOMAIN: &str = "PiglorOS.ResidentLostKeyAuthorization.v1";

/// The authorization for a key that a deletion log entry names, or none for an
/// entry that is no erasure's: only an erasure names a person key.
///
/// The entry's number has no part in it, so the same deletion keeps its digest
/// when starting again writes it anew.
#[must_use]
pub fn resident_log_entry_authorization(entry: &ResidentLogEntryV1) -> Option<Hash> {
    matches!(entry.deletion, ResidentDeletionV1::Erasure { .. })
        .then(|| Hash::from_bytes(domain_hash(LOG_ENTRY_DOMAIN, &unnumbered_entry(entry))))
}

/// The authorization for a person key that is recorded as lost.
#[must_use]
pub fn resident_lost_key_authorization(key_id: [u8; 16], person: EntityId, epoch: u64) -> Hash {
    let bytes = encoded(|out| {
        out.array(4);
        out.byte_string(&key_id);
        out.unsigned(u64::from(ResidentRoleV1::PersonData.code()));
        out.byte_string(&person.inner().to_bytes());
        out.unsigned(epoch);
    });
    Hash::from_bytes(domain_hash(LOST_KEY_DOMAIN, &bytes))
}
