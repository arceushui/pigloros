//! In-memory [`ReleaseSourceV1`] that verifies held bytes on every read without caching.
//!
//! Because `from_bytes` keys each blob by the SHA-256 of its own bytes, an altered blob
//! surfaces as an unexpected key (`BoundsExceeded`); `DigestMismatch` is unreachable here.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::oci::{
    verify_oci_closure_v1, BundleAddressV1, ReleaseSourceErrorV1, ReleaseSourceV1,
    VerifiedReleaseBundleV1,
};
use crate::{sha256_digest, EMPTY_CONFIG_BYTES, EMPTY_CONFIG_DIGEST};

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum InMemoryReleaseErrorV1 {
    #[error("in-memory release manifest has no valid address")]
    InvalidAddress,
    #[error("in-memory release address is duplicated")]
    DuplicateAddress,
    #[error("in-memory release source is empty")]
    Empty,
}

#[derive(Clone, Debug)]
pub struct InMemoryReleaseEntryV1 {
    address: BundleAddressV1,
    manifest: Vec<u8>,
    blobs: BTreeMap<String, Vec<u8>>,
}

impl InMemoryReleaseEntryV1 {
    /// An entry from the exact manifest bytes and the layer blobs.
    ///
    /// The address is the SHA-256 digest and the length of `manifest`, and each blob is keyed
    /// by the SHA-256 digest of its own bytes. The fixed empty-config blob `{}`, which the
    /// verifier expects in every closure, is always added, so `blobs` omit it.
    ///
    /// # Errors
    /// Returns `InvalidAddress` when `manifest` is empty or larger than the V1 manifest bound.
    pub fn from_bytes(
        manifest: Vec<u8>,
        blobs: Vec<Vec<u8>>,
    ) -> Result<Self, InMemoryReleaseErrorV1> {
        let address = BundleAddressV1::new(sha256_digest(&manifest), manifest.len() as u64)
            .map_err(|_| InMemoryReleaseErrorV1::InvalidAddress)?;
        let mut keyed = BTreeMap::new();
        keyed.insert(EMPTY_CONFIG_DIGEST.to_owned(), EMPTY_CONFIG_BYTES.to_vec());
        for bytes in blobs {
            keyed.insert(sha256_digest(&bytes), bytes);
        }
        Ok(Self {
            address,
            manifest,
            blobs: keyed,
        })
    }

    #[must_use]
    pub const fn address(&self) -> &BundleAddressV1 {
        &self.address
    }

    fn verify(&self) -> Result<VerifiedReleaseBundleV1, ReleaseSourceErrorV1> {
        verify_oci_closure_v1(
            self.address.clone(),
            self.manifest.clone(),
            self.blobs.clone(),
        )
    }
}

#[derive(Clone, Debug)]
pub struct InMemoryReleaseSourceV1 {
    entries: Arc<BTreeMap<BundleAddressV1, InMemoryReleaseEntryV1>>,
}

impl InMemoryReleaseSourceV1 {
    /// A source over `entries`.
    ///
    /// # Errors
    /// Returns `Empty` for no entry and `DuplicateAddress` when two entries share an address.
    pub fn new(entries: Vec<InMemoryReleaseEntryV1>) -> Result<Self, InMemoryReleaseErrorV1> {
        if entries.is_empty() {
            return Err(InMemoryReleaseErrorV1::Empty);
        }
        let mut held = BTreeMap::new();
        for entry in entries {
            if held.insert(entry.address.clone(), entry).is_some() {
                return Err(InMemoryReleaseErrorV1::DuplicateAddress);
            }
        }
        Ok(Self {
            entries: Arc::new(held),
        })
    }
}

impl ReleaseSourceV1 for InMemoryReleaseSourceV1 {
    /// Verify the held closure at `address` on every call.
    ///
    /// # Errors
    /// Returns `NotFound` for an address no entry holds, and otherwise the verifier's closed
    /// error for the held bytes.
    fn read_verified(
        &self,
        address: &BundleAddressV1,
    ) -> Result<VerifiedReleaseBundleV1, ReleaseSourceErrorV1> {
        self.entries
            .get(address)
            .ok_or(ReleaseSourceErrorV1::NotFound)
            .and_then(InMemoryReleaseEntryV1::verify)
    }
}
