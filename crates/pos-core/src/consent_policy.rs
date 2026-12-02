//! The clear policy of an encrypted consent grant.

use crate::consent::ConsentCodecError;
use crate::ids::EntityId;

/// The clear fields of a grant. These values alone confer no authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsentGrantPolicyV1 {
    /// The non-nil subject and committed Event entity.
    pub subject_id: EntityId,
    /// The non-nil grantee.
    pub grantee_id: EntityId,
    /// The unkeyed digest of the purpose plaintext.
    pub purpose_digest: [u8; 32],
    /// The four modality bits.
    pub modalities: u8,
    /// 0 = no floor, 1 = the geographic floor.
    pub min_geo_resolution: u8,
    /// Whether the grant permits a Fork.
    pub fork_permitted: bool,
    /// Whether the grant permits export.
    pub export_permitted: bool,
    /// 0 remains session-only.
    pub retention_days: u16,
    /// 0 remains no expiry.
    pub expiry_secs: u32,
    /// The positive committed logical sequence and first-commit origin sequence.
    pub grant_seq: u64,
}

impl ConsentGrantPolicyV1 {
    /// Check the clear fields against the grant contract.
    ///
    /// # Errors
    /// Returns [`ConsentCodecError::FieldOutOfBounds`] for a nil subject or
    /// grantee, an unknown modality bit, a geographic floor above 1, or a
    /// zero grant sequence.
    pub fn validate(&self) -> Result<(), ConsentCodecError> {
        if self.subject_id.inner().to_bytes() == [0; 16]
            || self.grantee_id.inner().to_bytes() == [0; 16]
            || self.modalities & !0x0f != 0
            || self.min_geo_resolution > 1
            || self.grant_seq == 0
        {
            Err(ConsentCodecError::FieldOutOfBounds)
        } else {
            Ok(())
        }
    }
}
