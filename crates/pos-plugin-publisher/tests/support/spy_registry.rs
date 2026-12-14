#![cfg(any(test, feature = "test-support"))]

use std::{
    cell::RefCell,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use pos_conformance::PluginTrustPolicyAnchorV1;
use pos_core::TimelineId;
use pos_crypto::plugin_manifest::VerifiedPluginReleaseSignatureV1;
use pos_crypto::plugin_trust::{
    ValidatedPluginManifestProjectionV1, VerifiedPluginTrustEvidenceV1,
};
use pos_plugin_content::ValidatedPluginBundleContentV1;
use pos_store::memory::MemoryStore;
use pos_store::plugin_trust_registry::{
    ActivationEventInputV1, ActiveReleaseV1, AdmittedPluginReleaseReceiptV1,
    CurrentReleaseEvaluationV1, PluginRollbackReceiptV1, PluginTrustLedgerRowV1,
    PluginTrustPolicyRegistryErrorV1, PluginTrustPolicyRegistryV1, PolicyAdvanceOutcomeV1,
    ProvisionOutcomeV1, RetainedPolicyStateV1, RetainedReleaseDecisionV1, TrustEvaluationPointV1,
    TrustedUtcSecondV1,
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdmitCall {
    pub release_proof: Box<VerifiedPluginReleaseSignatureV1>,
    pub utc: i64,
    pub tick: u64,
    pub tps1: Vec<u8>,
    pub timeline: TimelineId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Call {
    Admit(AdmitCall),
    Evaluate {
        stamp: u64,
        utc: i64,
        tick: u64,
    },
}

pub struct SpyRegistry {
    pub store: MemoryStore,
    pub admits: Vec<AdmitCall>,
    pub rollbacks: Vec<AdmitCall>,
    pub forced: Option<PluginTrustPolicyRegistryErrorV1>,
    pub calls: RefCell<Vec<Call>>,
    pub clock: Option<Arc<AtomicU64>>,
    historical_evaluation: Option<CurrentReleaseEvaluationV1>,
}

impl SpyRegistry {
    #[must_use]
    pub const fn new(store: MemoryStore) -> Self {
        Self {
            store,
            admits: Vec::new(),
            rollbacks: Vec::new(),
            forced: None,
            calls: RefCell::new(Vec::new()),
            clock: None,
            historical_evaluation: None,
        }
    }

    #[must_use]
    pub const fn with_clock(store: MemoryStore, clock: Arc<AtomicU64>) -> Self {
        Self {
            store,
            admits: Vec::new(),
            rollbacks: Vec::new(),
            forced: None,
            calls: RefCell::new(Vec::new()),
            clock: Some(clock),
            historical_evaluation: None,
        }
    }

    pub fn simulate_historical_evaluation(&mut self, evaluation: CurrentReleaseEvaluationV1) {
        self.historical_evaluation = Some(evaluation);
    }

    fn next_stamp(&self) -> u64 {
        self.clock
            .as_ref()
            .map_or(0, |clock| clock.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

type Registry<T> = Result<T, PluginTrustPolicyRegistryErrorV1>;

impl PluginTrustPolicyRegistryV1 for SpyRegistry {
    fn provision(
        &mut self,
        anchor: &PluginTrustPolicyAnchorV1,
        tps1_bytes: &[u8],
    ) -> Registry<ProvisionOutcomeV1> {
        self.store.provision(anchor, tps1_bytes)
    }

    fn admit(
        &mut self,
        anchor: &PluginTrustPolicyAnchorV1,
        tps1_bytes: &[u8],
        evidence: &VerifiedPluginTrustEvidenceV1,
        projection: &ValidatedPluginManifestProjectionV1,
        (release_proof, content_proof): (
            &VerifiedPluginReleaseSignatureV1,
            &ValidatedPluginBundleContentV1,
        ),
        point: TrustEvaluationPointV1,
        activation: ActivationEventInputV1,
    ) -> Registry<AdmittedPluginReleaseReceiptV1> {
        let call = AdmitCall {
            release_proof: Box::new(*release_proof),
            utc: point.trusted_utc.as_i64(),
            tick: point.tick,
            tps1: tps1_bytes.to_vec(),
            timeline: activation.timeline,
        };
        self.calls.get_mut().push(Call::Admit(call.clone()));
        self.admits.push(call);
        if let Some(error) = self.forced {
            return Err(error);
        }
        self.store.admit(
            anchor,
            tps1_bytes,
            evidence,
            projection,
            (release_proof, content_proof),
            point,
            activation,
        )
    }

    fn advance_policy(
        &mut self,
        anchor: &PluginTrustPolicyAnchorV1,
        tps1_bytes: &[u8],
        evidence: &VerifiedPluginTrustEvidenceV1,
        trusted_utc: TrustedUtcSecondV1,
        tick: u64,
    ) -> Registry<PolicyAdvanceOutcomeV1> {
        self.store
            .advance_policy(anchor, tps1_bytes, evidence, trusted_utc, tick)
    }

    fn rollback(
        &mut self,
        anchor: &PluginTrustPolicyAnchorV1,
        tps1_bytes: &[u8],
        evidence: &VerifiedPluginTrustEvidenceV1,
        target: &ValidatedPluginManifestProjectionV1,
        (release_proof, content_proof): (
            &VerifiedPluginReleaseSignatureV1,
            &ValidatedPluginBundleContentV1,
        ),
        point: TrustEvaluationPointV1,
        activation: ActivationEventInputV1,
    ) -> Registry<PluginRollbackReceiptV1> {
        self.rollbacks.push(AdmitCall {
            release_proof: Box::new(*release_proof),
            utc: point.trusted_utc.as_i64(),
            tick: point.tick,
            tps1: tps1_bytes.to_vec(),
            timeline: activation.timeline,
        });
        if let Some(error) = self.forced {
            return Err(error);
        }
        self.store.rollback(
            anchor,
            tps1_bytes,
            evidence,
            target,
            (release_proof, content_proof),
            point,
            activation,
        )
    }

    fn retained_release_decision(
        &self,
        scope: &str,
        pmf1_digest: [u8; 32],
    ) -> Registry<Option<RetainedReleaseDecisionV1>> {
        self.store.retained_release_decision(scope, pmf1_digest)
    }

    fn active_release(&self, scope: &str, plugin_id: &str) -> Registry<Option<ActiveReleaseV1>> {
        self.store.active_release(scope, plugin_id)
    }

    fn retained_policy_state(&self, scope: &str) -> Registry<RetainedPolicyStateV1> {
        self.store.retained_policy_state(scope)
    }

    fn ledger(&self, scope: &str) -> Registry<Vec<PluginTrustLedgerRowV1>> {
        self.store.ledger(scope)
    }

    fn evaluate_current_release(
        &self,
        anchor: &PluginTrustPolicyAnchorV1,
        tps1_bytes: &[u8],
        evidence: &VerifiedPluginTrustEvidenceV1,
        projection: &ValidatedPluginManifestProjectionV1,
        trusted_utc: TrustedUtcSecondV1,
        tick: u64,
    ) -> Registry<CurrentReleaseEvaluationV1> {
        let call = Call::Evaluate {
            stamp: self.next_stamp(),
            utc: trusted_utc.as_i64(),
            tick,
        };
        self.calls.borrow_mut().push(call);
        if let Some(evaluation) = &self.historical_evaluation {
            return Ok(evaluation.clone());
        }
        self.store.evaluate_current_release(
            anchor,
            tps1_bytes,
            evidence,
            projection,
            trusted_utc,
            tick,
        )
    }

    fn evaluate_retained_release(
        &self,
        scope: &str,
        ptr1_histories: &[&[u8]],
        prv1_histories: &[&[u8]],
        projection: &ValidatedPluginManifestProjectionV1,
        trusted_utc: TrustedUtcSecondV1,
        tick: u64,
    ) -> Registry<CurrentReleaseEvaluationV1> {
        let call = Call::Evaluate {
            stamp: self.next_stamp(),
            utc: trusted_utc.as_i64(),
            tick,
        };
        self.calls.borrow_mut().push(call);
        if let Some(evaluation) = &self.historical_evaluation {
            return Ok(evaluation.clone());
        }
        self.store.evaluate_retained_release(
            scope,
            ptr1_histories,
            prv1_histories,
            projection,
            trusted_utc,
            tick,
        )
    }
}
