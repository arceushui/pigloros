//! The client corpus of `pigloros.fixture.client-conformance` 1.0.0: its family records and
//! the adapter that judges the transcripts kept of a client.
//!
//! A fixture of this corpus holds one family of client cases. Its payload names each case with
//! its rules, and its oracle is the family record: deterministic CBOR with `format`
//! `pigloros.client-family-outcome.v1`, `family` and `cases`, each an `id` and the case's
//! canonical `outcome`.

use std::collections::BTreeMap;

use ciborium::value::Value;
use serde::Deserialize;
use serde_json::json;

use crate::client_transcript::{
    check_client_transcript_v1, client_outcome_bytes_v1, ClientFixtureRulesV1, GatewayContractV1,
    TranscriptRejectionV1,
};
use crate::evaluator::{
    AdapterError, CaseAttempt, FixtureExecutorV1, ResourceUsage, SubjectAdapter,
    SubjectObservation, SubjectResult,
};
use crate::evaluator_protocol::SubjectAdapterKind;
use crate::profile::ProviderKey;

/// The provider of the client corpus.
pub const CLIENT_PROVIDER_ID: &str = "pigloros.fixture.client-conformance";
/// The provider contract version.
pub const CLIENT_PROVIDER_VERSION: &str = "1.0.0";
/// The capability every fixture of the corpus declares.
pub const CLIENT_CAPABILITY: &str = "read-recorded-transcript";
/// The seven family names in the order of their codes.
pub const CLIENT_FAMILIES: [&str; 7] = [
    "positive",
    "denied",
    "malformed",
    "resource-exhaustion",
    "deletion-redaction",
    "downgrade",
    "independent-evaluation",
];
/// The schema member of each family, which the executor declaration pins.
pub const CLIENT_FAMILY_SCHEMAS: [&[u8]; 7] = [
    include_bytes!("../../../fixtures/client-conformance/families/positive.schema.json"),
    include_bytes!("../../../fixtures/client-conformance/families/denied.schema.json"),
    include_bytes!("../../../fixtures/client-conformance/families/malformed.schema.json"),
    include_bytes!("../../../fixtures/client-conformance/families/resource-exhaustion.schema.json"),
    include_bytes!("../../../fixtures/client-conformance/families/deletion-redaction.schema.json"),
    include_bytes!("../../../fixtures/client-conformance/families/downgrade.schema.json"),
    include_bytes!(
        "../../../fixtures/client-conformance/families/independent-evaluation.schema.json"
    ),
];

const PAYLOAD_FORMAT: &str = "pigloros.client-family-payload.v1";
const RECORD_FORMAT: &str = "pigloros.client-family-outcome.v1";

#[derive(Deserialize)]
struct Payload {
    format: String,
    family: String,
    contract_digest: Value,
    cases: Vec<PayloadCase>,
}

#[derive(Deserialize)]
struct PayloadCase {
    id: String,
    rules: Value,
}

/// The family record of `cases`, each a case id with its canonical outcome.
///
/// Returns `None` when an outcome is not a CBOR value that an outcome can hold.
#[must_use]
pub fn client_family_record_v1(family: &str, cases: &[(&str, &[u8])]) -> Option<Vec<u8>> {
    let entry = |(id, outcome): &(&str, &[u8])| {
        let read = ciborium::from_reader::<serde_json::Value, _>(*outcome);
        read.ok()
            .map(|outcome| json!({"id": id, "outcome": outcome}))
    };
    let cases: Option<Vec<_>> = cases.iter().map(entry).collect();
    cases.map(|cases| {
        client_outcome_bytes_v1(&json!({
            "format": RECORD_FORMAT,
            "family": family,
            "cases": cases,
        }))
    })
}

/// The exact declaration of [`ClientFamilyAdapterV1`] for the client build
/// `implementation_digest`.
#[must_use]
pub fn client_family_executor_v1(implementation_digest: [u8; 32]) -> FixtureExecutorV1 {
    FixtureExecutorV1 {
        provider: ProviderKey {
            provider_id: CLIENT_PROVIDER_ID.to_owned(),
            contract_version: CLIENT_PROVIDER_VERSION.to_owned(),
            abi_major: 1,
            abi_minor: 0,
        },
        subject_adapter: SubjectAdapterKind::ExportedArtifact,
        schema_digests: CLIENT_FAMILY_SCHEMAS.map(|schema| *blake3::hash(schema).as_bytes()),
        implementation_digest,
        capability_ids: vec![CLIENT_CAPABILITY.to_owned()],
    }
}

/// The exported-artifact adapter of one client build: it judges the transcripts kept of it.
#[derive(Debug)]
pub struct ClientFamilyAdapterV1<'a> {
    /// The pinned contract that every payload must name.
    pub contract: &'a GatewayContractV1,
    /// The `ImplementationIdentityV1` binary digest of the client.
    pub implementation_digest: [u8; 32],
    /// The kept transcript of each case, by case id. A case without one is not executed.
    pub transcripts: &'a BTreeMap<String, Vec<u8>>,
}

impl ClientFamilyAdapterV1<'_> {
    /// The observed record of the family in `payload`; `None` when it is not executed.
    fn observe(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let payload = ciborium::from_reader::<Payload, _>(payload).ok()?;
        let digest = self.contract.digest();
        let pinned = payload.contract_digest.as_bytes();
        let readable = payload.format == PAYLOAD_FORMAT
            && pinned.is_some_and(|pinned| pinned.as_slice() == digest)
            && !payload.cases.is_empty();
        let mut outcomes = Vec::new();
        let mut missing = !readable;
        let mut broken = false;
        for case in &payload.cases {
            let rules = serde_json::to_vec(&case.rules).ok();
            let rules = rules.and_then(|rules| ClientFixtureRulesV1::parse(&rules).ok());
            let transcript = self.transcripts.get(&case.id);
            let judged = rules.zip(transcript).map(|(rules, transcript)| {
                check_client_transcript_v1(self.contract, &rules, transcript)
            });
            match judged {
                Some(Ok(outcome)) => outcomes.push((case.id.as_str(), outcome)),
                Some(Err(rejection @ TranscriptRejectionV1::Fail { .. })) => {
                    let rejected = json!({"rejected": rejection.code()});
                    outcomes.push((case.id.as_str(), client_outcome_bytes_v1(&rejected)));
                    broken = true;
                }
                Some(Err(TranscriptRejectionV1::Unavailable(_))) | None => missing = true,
            }
        }
        let cases: Vec<_> = outcomes
            .iter()
            .map(|(id, outcome)| (*id, outcome.as_slice()))
            .collect();
        let executed = readable && (broken || !missing);
        executed
            .then(|| client_family_record_v1(&payload.family, &cases))
            .flatten()
    }
}

impl SubjectAdapter for ClientFamilyAdapterV1<'_> {
    fn kind(&self) -> SubjectAdapterKind {
        SubjectAdapterKind::ExportedArtifact
    }

    fn subject_artifact_digest(&self) -> [u8; 32] {
        self.implementation_digest
    }

    fn execute(&mut self, attempt: &CaseAttempt) -> Result<SubjectObservation, AdapterError> {
        let record = self.observe(&attempt.payload.bytes);
        let observation = record.map(|record| SubjectObservation {
            usage: ResourceUsage {
                output_bytes: record.len() as u64,
                ..ResourceUsage::default()
            },
            result: SubjectResult::Output(record),
        });
        observation.ok_or(AdapterError::Unavailable)
    }
}
