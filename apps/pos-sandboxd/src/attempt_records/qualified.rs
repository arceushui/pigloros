//! Bind TME2 to the admitted execution and authenticate the resulting response.

use pos_reference::sandbox_provider_protocol::{
    AdmissionGrant, AttemptEvidence, AttemptEvidenceContext, AttemptResponse, LauncherReady,
    LocalNetworkAdmission, NamespaceIdentity, SandboxProviderProtocolError,
};

use super::{AttemptRecords, EvidenceFault};
use crate::{AdmittedRuntimeKey, IssuedGrant, ProviderNamespaces};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct VerifiedQualification {
    evidence: AttemptEvidence,
    ready: Option<LauncherReady>,
    namespaces: [NamespaceIdentity; 6],
}

impl VerifiedQualification {
    #[cfg(feature = "test-support")]
    pub(super) const fn ready(&self) -> Option<&LauncherReady> {
        self.ready.as_ref()
    }

    pub(super) fn first(
        records: &AttemptRecords,
        grant: &IssuedGrant,
        ready: Option<LauncherReady>,
        namespaces: ProviderNamespaces,
    ) -> Result<(Self, AdmissionGrant), EvidenceFault> {
        Self::check(
            records,
            grant,
            ready,
            namespaces
                .namespaces()
                .identities()
                .map(crate::KernelIdentity::namespace),
            None,
        )
    }

    pub(super) fn successor(
        &self,
        records: &AttemptRecords,
        grant: &IssuedGrant,
    ) -> Result<(Self, AdmissionGrant), EvidenceFault> {
        Self::check(
            records,
            grant,
            self.ready.clone(),
            self.namespaces,
            Some(&self.evidence),
        )
    }

    fn check(
        records: &AttemptRecords,
        grant: &IssuedGrant,
        ready: Option<LauncherReady>,
        namespaces: [NamespaceIdentity; 6],
        previous: Option<&AttemptEvidence>,
    ) -> Result<(Self, AdmissionGrant), EvidenceFault> {
        let authority = grant
            .evidence_authority()
            .ok_or(EvidenceFault::Unrepresentable)?;
        let admitted = AdmissionGrant::from_canonical_cbor(grant.bytes())?;
        let planned_endpoints = grant
            .local_network()
            .map_or_else(Vec::new, LocalNetworkAdmission::planned_endpoints);
        let context = AttemptEvidenceContext {
            attempt_id: admitted.attempt_id,
            agr1_digest: grant.digest(),
            elm1_digest: grant.effective_limits_digest(),
            limits: authority.limits,
            mode: grant.execution_mode(),
            architecture: authority.syscall_set.architecture,
            syscall_set: authority.syscall_set,
            ready: ready.as_ref(),
            provider_namespaces: &namespaces,
            planned_endpoints: &planned_endpoints,
        };
        let evidence = AttemptEvidence::verify(
            records.requested.clone(),
            records.observed.clone(),
            records.termination.clone(),
            previous,
            &context,
        )?;
        Ok((
            Self {
                evidence,
                ready,
                namespaces,
            },
            admitted,
        ))
    }

    pub(super) fn verify_response(
        &self,
        response: &AttemptResponse<'_>,
        grant: &IssuedGrant,
        key: AdmittedRuntimeKey<'_>,
    ) -> Result<(), SandboxProviderProtocolError> {
        self.evidence
            .verify_response(response, grant.negative_probe_evidence(), key.key())
    }
}
