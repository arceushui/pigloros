use pos_owner_bridge_codec::{
    CoseEs256PublicKey, OwnerBridgeCodecError, OwnerUserHandle, PrfInput,
    SubjectCredentialBindingInputV1, SubjectCredentialBindingV1, SubjectId, TransportCodes,
};

use crate::ceremony::plan::{Assertion, Registration};
use crate::ceremony::protocol_from_codec;
use crate::{BridgeError, OwnerError, PrfOutput};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootFingerprint([u8; 32]);

impl RootFingerprint {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        let difference = self
            .0
            .iter()
            .zip(other.0.iter())
            .fold(0_u8, |accumulated, (left, right)| {
                accumulated | (left ^ right)
            });
        difference == 0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnrollmentContext {
    pub owner_id: String,
    pub subject_id: SubjectId,
    pub epoch: u64,
    pub owner_window: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
pub struct SealInputs<'a> {
    context: &'a EnrollmentContext,
    credential_id: &'a [u8],
    prf_input: PrfInput,
}

impl<'a> SealInputs<'a> {
    pub(crate) const fn new(
        context: &'a EnrollmentContext,
        credential_id: &'a [u8],
        prf_input: PrfInput,
    ) -> Self {
        Self {
            context,
            credential_id,
            prf_input,
        }
    }

    #[must_use]
    pub const fn context(&self) -> &'a EnrollmentContext {
        self.context
    }

    #[must_use]
    pub const fn credential_id(&self) -> &'a [u8] {
        self.credential_id
    }

    #[must_use]
    pub const fn prf_input(&self) -> PrfInput {
        self.prf_input
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfirmedBinding {
    owner_id: String,
    subject_id: SubjectId,
    epoch: u64,
    credential_id: Vec<u8>,
    user_handle: OwnerUserHandle,
    public_key: CoseEs256PublicKey,
    backup_eligible: bool,
    backup_state: bool,
    sign_count: u32,
    transports: TransportCodes,
}

impl ConfirmedBinding {
    pub(crate) fn from_confirmation(
        context: &EnrollmentContext,
        registration: &Registration,
        user_handle: OwnerUserHandle,
        confirmation: Assertion,
    ) -> Result<Self, BridgeError> {
        let confirmed = Self {
            owner_id: context.owner_id.clone(),
            subject_id: context.subject_id,
            epoch: context.epoch,
            credential_id: registration.credential_id.clone(),
            user_handle,
            public_key: registration.public_key,
            backup_eligible: registration.backup_eligible,
            backup_state: confirmation.backup_state,
            sign_count: confirmation.sign_count,
            transports: registration.transports,
        };
        confirmed.binding().map_err(protocol_from_codec)?;
        Ok(confirmed)
    }

    /// # Errors
    ///
    /// Returns the codec failure when a field violates the closed binding schema.
    pub fn binding(&self) -> Result<SubjectCredentialBindingV1<'_>, OwnerBridgeCodecError> {
        SubjectCredentialBindingV1::new(SubjectCredentialBindingInputV1 {
            owner_id: &self.owner_id,
            subject_id: self.subject_id,
            epoch: self.epoch,
            credential_id: &self.credential_id,
            user_handle: self.user_handle,
            public_key: self.public_key,
            backup_eligible: self.backup_eligible,
            backup_state: self.backup_state,
            sign_count: self.sign_count,
            transports: self.transports,
        })
    }
}

pub trait EnrollmentPort {
    type Candidate;

    /// # Errors
    ///
    /// Returns the adapter failure.
    fn credential_unbound(&mut self, credential_id: &[u8]) -> Result<bool, OwnerError>;

    /// # Errors
    ///
    /// Returns the adapter failure.
    fn seal_candidate(
        &mut self,
        prf: PrfOutput<'_>,
        inputs: SealInputs<'_>,
    ) -> Result<(Self::Candidate, RootFingerprint), OwnerError>;

    /// # Errors
    ///
    /// Returns the adapter failure for a wrong PRF, a tampered wrap or a tampered tag.
    fn confirm_candidate(
        &mut self,
        candidate: &Self::Candidate,
        prf: PrfOutput<'_>,
    ) -> Result<RootFingerprint, OwnerError>;

    /// # Errors
    ///
    /// Returns the adapter failure.
    fn commit(
        &mut self,
        candidate: Self::Candidate,
        binding: ConfirmedBinding,
    ) -> Result<(), OwnerError>;

    fn abandon(&mut self, candidate: Self::Candidate);
}
