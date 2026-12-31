use pos_core::{
    local_erasure_signature_message_v1, CanonicalBytes, ErasureHostErrorV1, ErasureLifecycleV1,
    ErasureReferenceV1, KeyIdentityV1, KeyRoleV1, LocalErasureSignaturePurposeV1,
    LocalErasureSignatureV1, LocalErasureSignerIdentityV1, OwnerIdV1,
};
use pos_crypto::key_roles::{sign_for_registered_role, SigningKeyMaterial};

use crate::erasure_host::LocalFreezePreparationV1;
use crate::{ErasureCommandSenderV1, ErasureExecutionHostV1};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalErasureSigningRequestV1 {
    FreezeAuthorization {
        request: ErasureReferenceV1,
        body: ErasureReferenceV1,
    },
    OwnerResult {
        owner_result: ErasureReferenceV1,
    },
    ReceiptBody {
        request: ErasureReferenceV1,
        body: ErasureReferenceV1,
    },
}

pub struct LocalErasureSignerV1 {
    key: SigningKeyMaterial,
    identity: KeyIdentityV1,
}

impl LocalErasureSignerV1 {
    #[must_use]
    pub const fn new(key: SigningKeyMaterial, owner: OwnerIdV1, epoch: u64) -> Self {
        Self {
            key,
            identity: KeyIdentityV1::from_parts(owner, KeyRoleV1::TimelineIntegritySigning, epoch),
        }
    }

    /// # Errors
    /// [`ErasureHostErrorV1::AuthorizationDenied`] when the digest does not
    /// re-derive, an owner result's ELO1 or effect is not committed, or the
    /// key registry refuses this key; [`ErasureHostErrorV1::Conflict`] for
    /// an owner result the active attempt does not dispatch; otherwise the
    /// payload-free error of a host that is not ready or a store that
    /// cannot be read or written.
    pub fn sign(
        &self,
        host: &mut ErasureExecutionHostV1,
        request: LocalErasureSigningRequestV1,
    ) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
        host.command_sender().and_then(|mut sender| {
            rederived(&mut sender, request)
                .and_then(|(purpose, digest)| self.signed(&mut sender, purpose, digest))
        })
    }

    fn signed(
        &self,
        sender: &mut ErasureCommandSenderV1<'_>,
        purpose: LocalErasureSignaturePurposeV1,
        digest: ErasureReferenceV1,
    ) -> Result<ErasureReferenceV1, ErasureHostErrorV1> {
        sender
            .local_signing_registry()
            .and_then(|mut registry| {
                local_erasure_signature_message_v1(purpose, digest)
                    .ok()
                    .and_then(|message| {
                        sign_for_registered_role(
                            &mut registry,
                            &self.key,
                            self.identity,
                            &CanonicalBytes::from_vec(message),
                        )
                        .ok()
                    })
                    .and_then(|signature| {
                        LocalErasureSignatureV1 {
                            purpose,
                            signed_digest: digest,
                            signer_identity: LocalErasureSignerIdentityV1 {
                                owner_id: self.identity.owner_id.as_str().as_bytes().to_vec(),
                                epoch: self.identity.epoch,
                            },
                            signature: *signature.as_bytes(),
                        }
                        .to_canonical_cbor()
                        .ok()
                    })
                    .ok_or(ErasureHostErrorV1::AuthorizationDenied)
            })
            .and_then(|record| sender.retain_local_erasure_object(&record))
    }
}

fn rederived(
    sender: &mut ErasureCommandSenderV1<'_>,
    request: LocalErasureSigningRequestV1,
) -> Result<(LocalErasureSignaturePurposeV1, ErasureReferenceV1), ErasureHostErrorV1> {
    match request {
        LocalErasureSigningRequestV1::FreezeAuthorization { request, body } => sender
            .local_request_lifecycle(request)
            .and_then(|lifecycle| refused_unless(lifecycle == ErasureLifecycleV1::Authorized))
            .and_then(|()| sender.local_freeze_preparation(request))
            .and_then(|(preparation, _)| {
                refused_unless(preparation == LocalFreezePreparationV1::Sign(body))
            })
            .map(|()| (LocalErasureSignaturePurposeV1::FreezeAuthorization, body)),
        LocalErasureSigningRequestV1::OwnerResult { owner_result } => sender
            .verified_owner_result(owner_result)
            .map(|()| (LocalErasureSignaturePurposeV1::OwnerResult, owner_result)),
        LocalErasureSigningRequestV1::ReceiptBody { request, body } => sender
            .prepare_local_receipt(request)
            .and_then(|preparation| refused_unless(preparation.body == body))
            .map(|()| (LocalErasureSignaturePurposeV1::ReceiptBody, body)),
    }
}

const fn refused_unless(rederived: bool) -> Result<(), ErasureHostErrorV1> {
    if rederived {
        Ok(())
    } else {
        Err(ErasureHostErrorV1::AuthorizationDenied)
    }
}
