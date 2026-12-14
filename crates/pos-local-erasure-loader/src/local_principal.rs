use pos_core::{
    AuthorityPersistenceErrorV1, AuthorityPersistencePortV1, CapabilityGrantV1, Hash, TimelineId,
};
use thiserror::Error;
use ulid::Ulid;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum LocalPrincipalReadErrorV1 {
    #[error("Local Principal authority is unavailable")]
    Unavailable,
    #[error(
        "the store's Local Principal authority record is unreadable or conflicts with its \
         authority Timeline; restore the store from a backup"
    )]
    Corrupt,
}

#[must_use]
pub fn derived_hash(context: &str) -> Hash {
    Hash::from_bytes(blake3::derive_key(context, &[]))
}

#[must_use]
pub fn derived_timeline(context: &str) -> TimelineId {
    let digest = blake3::derive_key(context, &[]);
    let mut identity = [0; 16];
    identity.copy_from_slice(&digest[..16]);
    TimelineId::from_ulid(Ulid::from_bytes(identity))
}

#[must_use]
pub fn local_principal_grant_id() -> Hash {
    derived_hash("pigloros gateway local principal grant v1")
}

#[must_use]
pub fn local_principal_authority_timeline() -> TimelineId {
    derived_timeline("pigloros gateway local principal authority timeline v1")
}

#[must_use]
pub fn local_principal_consent_timeline() -> TimelineId {
    derived_timeline("pigloros gateway local principal consent timeline v1")
}

/// # Errors
/// Returns [`LocalPrincipalReadErrorV1::Unavailable`] when the authority
/// records cannot be read and [`LocalPrincipalReadErrorV1::Corrupt`] when
/// the recorded chain is invalid.
pub fn recorded_registry_digest<S>(store: &S) -> Result<Option<Hash>, LocalPrincipalReadErrorV1>
where
    S: AuthorityPersistencePortV1 + ?Sized,
{
    store
        .load_authority(local_principal_grant_id())
        .map(Some)
        .or_else(absent_authority)
        .map(|persisted| {
            persisted.and_then(|persisted| {
                persisted
                    .chain()
                    .grants()
                    .last()
                    .map(CapabilityGrantV1::authority_registry_digest)
            })
        })
}

const fn absent_authority<T>(
    error: AuthorityPersistenceErrorV1,
) -> Result<Option<T>, LocalPrincipalReadErrorV1> {
    match error {
        AuthorityPersistenceErrorV1::Conflict => Ok(None),
        AuthorityPersistenceErrorV1::Unavailable => Err(LocalPrincipalReadErrorV1::Unavailable),
        _ => Err(LocalPrincipalReadErrorV1::Corrupt),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use pos_core::{
        AuthorityCommitOutcomeV1, AuthorityMutationPermitV1, AuthorityPersistenceBindingV1,
        AuthorizationDenialEvidenceV1, AuthorizationDenialPermitV1, CapabilityRevocationV1,
        PersistedAuthorityV1,
    };

    use super::*;

    struct Failing(AuthorityPersistenceErrorV1);

    impl AuthorityPersistencePortV1 for Failing {
        fn bind_authority_persistence(
            &mut self,
            _binding: AuthorityPersistenceBindingV1,
        ) -> Result<(), AuthorityPersistenceErrorV1> {
            Err(self.0)
        }

        fn issue_capability_grant(
            &mut self,
            _permit: AuthorityMutationPermitV1,
            _grant: &CapabilityGrantV1,
        ) -> Result<AuthorityCommitOutcomeV1, AuthorityPersistenceErrorV1> {
            Err(self.0)
        }

        fn revoke_capability_grant(
            &mut self,
            _permit: AuthorityMutationPermitV1,
            _revocation: &CapabilityRevocationV1,
        ) -> Result<AuthorityCommitOutcomeV1, AuthorityPersistenceErrorV1> {
            Err(self.0)
        }

        fn load_authority(
            &self,
            _leaf_grant_id: Hash,
        ) -> Result<PersistedAuthorityV1, AuthorityPersistenceErrorV1> {
            Err(self.0)
        }

        fn record_authorization_denial(
            &mut self,
            _permit: AuthorizationDenialPermitV1,
        ) -> Result<(), AuthorityPersistenceErrorV1> {
            Err(self.0)
        }

        fn load_authorization_denials(
            &self,
            _after: u64,
            _limit: usize,
        ) -> Result<Vec<(u64, AuthorizationDenialEvidenceV1)>, AuthorityPersistenceErrorV1>
        {
            Err(self.0)
        }
    }

    #[test]
    fn the_local_principal_identities_are_their_fixed_derivations() {
        let grant = blake3::derive_key("pigloros gateway local principal grant v1", &[]);
        assert_eq!(local_principal_grant_id(), Hash::from_bytes(grant));
        let timeline = blake3::derive_key(
            "pigloros gateway local principal authority timeline v1",
            &[],
        );
        let mut prefix = [0; 16];
        prefix.copy_from_slice(&timeline[..16]);
        assert_eq!(
            local_principal_authority_timeline(),
            TimelineId::from_ulid(Ulid::from_bytes(prefix))
        );
        let consents =
            blake3::derive_key("pigloros gateway local principal consent timeline v1", &[]);
        prefix.copy_from_slice(&consents[..16]);
        assert_eq!(
            local_principal_consent_timeline(),
            TimelineId::from_ulid(Ulid::from_bytes(prefix))
        );
        assert_ne!(
            local_principal_consent_timeline(),
            local_principal_authority_timeline()
        );
        assert_ne!(derived_hash("a"), derived_hash("b"));
        assert_ne!(derived_timeline("a"), derived_timeline("b"));
    }

    #[test]
    fn the_recorded_registry_digest_maps_each_read_outcome() {
        assert_eq!(
            recorded_registry_digest(&Failing(AuthorityPersistenceErrorV1::Conflict)),
            Ok(None)
        );
        assert_eq!(
            recorded_registry_digest(&Failing(AuthorityPersistenceErrorV1::Unavailable)),
            Err(LocalPrincipalReadErrorV1::Unavailable)
        );
        for corrupt in [
            AuthorityPersistenceErrorV1::InvalidRecord,
            AuthorityPersistenceErrorV1::StaleEpoch,
            AuthorityPersistenceErrorV1::TimelineOrder,
        ] {
            assert_eq!(
                recorded_registry_digest(&Failing(corrupt)),
                Err(LocalPrincipalReadErrorV1::Corrupt)
            );
        }
        assert_eq!(
            LocalPrincipalReadErrorV1::Unavailable.to_string(),
            "Local Principal authority is unavailable"
        );
    }
}
