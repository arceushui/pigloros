use super::SandboxProviderProtocolError;

pub const RECONCILIATION_EVIDENCE_V1_DOMAIN: &[u8] = b"PiglorOS.ReconciliationEvidence.v1\0";

pub const RECONCILIATION_EVIDENCE_V1_BYTES: usize = 126;

const ARRAY_OF_TEN: u8 = 0x8a;
const ID16_HEAD: u8 = 0x50;
const DIGEST32_HEAD: [u8; 2] = [0x58, 0x20];
const TRUE: u8 = 0xf5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconciliationEvidenceFields {
    pub attempt_id: [u8; 16],
    pub agr1_digest: [u8; 32],
    pub terminal_spy1_digest: [u8; 32],
    pub final_sau1_digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconciliationEvidence {
    bytes: [u8; RECONCILIATION_EVIDENCE_V1_BYTES],
}

impl ReconciliationEvidence {
    /// # Errors
    /// `FieldOutOfBounds` for a zero attempt ID or digest.
    pub fn new(
        fields: &ReconciliationEvidenceFields,
    ) -> Result<Self, SandboxProviderProtocolError> {
        let digests = [
            fields.agr1_digest,
            fields.terminal_spy1_digest,
            fields.final_sau1_digest,
        ];
        if fields.attempt_id == [0; 16] || digests.contains(&[0; 32]) {
            return Err(SandboxProviderProtocolError::FieldOutOfBounds);
        }
        let mut bytes = [TRUE; RECONCILIATION_EVIDENCE_V1_BYTES];
        bytes[0] = ARRAY_OF_TEN;
        bytes[1] = ID16_HEAD;
        bytes[2..18].copy_from_slice(&fields.attempt_id);
        for (index, digest) in digests.iter().enumerate() {
            let start = 18 + 34 * index;
            bytes[start..start + 2].copy_from_slice(&DIGEST32_HEAD);
            bytes[start + 2..start + 34].copy_from_slice(digest);
        }
        Ok(Self { bytes })
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; RECONCILIATION_EVIDENCE_V1_BYTES] {
        &self.bytes
    }

    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(RECONCILIATION_EVIDENCE_V1_DOMAIN);
        hasher.update(&self.bytes);
        *hasher.finalize().as_bytes()
    }
}
