// The test corpus that reports on one client in one mode, built from the generated family
// files and the records its tests kept, and the CNR1 the evaluator makes of it.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use super::subject_crate::bounded_input::read_bounded;
use super::subject_crate::client_family::{
    client_family_executor_v1, client_family_record_v1, ClientFamilyAdapterV1, CLIENT_CAPABILITY,
    CLIENT_FAMILIES, CLIENT_FAMILY_SCHEMAS, CLIENT_PROVIDER_ID, CLIENT_PROVIDER_VERSION,
};
use super::subject_crate::client_transcript::{GatewayContractV1, MAX_TRANSCRIPT_BYTES};
use super::subject_crate::evaluator::evaluate;
use super::subject_crate::evaluator_protocol::{
    CaseStatus, ImplementationIdentity, IndependenceEvidence, SubjectAdapterKind,
};
use super::subject_crate::profile::IndependenceRequirements;
use serde::Deserialize;

use super::{
    selected_provider_corpus, trust_policy_operator, verified_evaluator_identity_with,
    CorpusSelection, FixtureScope, RealFamilyMembers, RealProviderFixtures, SecondFixture,
    TestResult,
};

/// The `GatewayClientConformance` claim layer.
const CLAIM_LAYER: u64 = 3;
const MODES: [&str; 2] = ["local", "air-gapped"];
/// The families that hold client cases, which are the mandatory ones.
const WITH_CASES: [&str; 4] = ["positive", "denied", "deletion-redaction", "downgrade"];
const BUDGET: [u64; 8] = [
    1 << 20,
    1 << 20,
    64,
    64,
    1 << 20,
    1 << 20,
    1 << 20,
    1 << 30,
];
const EVIDENCE: &[u8] = b"{\"evidence\":\"engineering\"}\n";
const MAX_CONTRACT_BYTES: u64 = 8 * 1024 * 1024;

/// What the runner is asked, as one JSON file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    client: String,
    mode: String,
    contract: PathBuf,
    /// The client case files, with the family files under `families`.
    cases: PathBuf,
    /// The kept transcripts and the main path's expected records.
    transcripts: PathBuf,
    /// The independence declaration of the evaluator.
    declaration: PathBuf,
    /// The shared-code audit.
    audit: PathBuf,
    reviewer_id: String,
    implementation: Identity,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    implementation_id: String,
    source_digest: String,
    build_digest: String,
    binary_digest: String,
    public_contract_digest: String,
    organization_id: Option<String>,
}

fn digest(hex: &str) -> TestResult<[u8; 32]> {
    Ok(*blake3::Hash::from_hex(hex)?.as_bytes())
}

impl Identity {
    fn implementation(&self) -> TestResult<ImplementationIdentity> {
        Ok(ImplementationIdentity {
            implementation_id: self.implementation_id.clone(),
            source_digest: digest(&self.source_digest)?,
            build_digest: digest(&self.build_digest)?,
            binary_digest: digest(&self.binary_digest)?,
            public_contract_digest: digest(&self.public_contract_digest)?,
            organization_id: self.organization_id.clone(),
        })
    }
}

/// Build the corpus of one mode, evaluate one client against it and write the CNR1, its
/// request, its bundle and its trust policy. The line names each family's outcome and the
/// mandatory families that did not pass.
///
/// # Errors
/// Returns an error when an input is missing or the evaluator refuses the corpus.
pub fn run(arguments: &[OsString]) -> TestResult<String> {
    let [request, output] = arguments else {
        return Err("arguments: <request.json> <output-directory>".into());
    };
    let request: Request = serde_json::from_slice(&fs::read(request)?)?;
    report(&request, Path::new(output))
}

/// The expected record of the positive family in `mode`: the main path as the tests of that
/// mode derived it, and the lost answer.
fn positive_record(request: &Request, mode: &str) -> TestResult<Vec<u8>> {
    let main = request
        .transcripts
        .join(format!("{mode}.main-path.expected.cbor"));
    let main = fs::read(main)?;
    let lost = fs::read(request.cases.join("lost-answer/outcome.cbor"))?;
    let cases: [(&str, &[u8]); 2] = [("main-path", &main), ("lost-answer", &lost)];
    client_family_record_v1("positive", &cases)
        .ok_or_else(|| "an expected outcome is not CBOR".into())
}

/// The fixtures of the seven families. The one of the positive family is its Local one.
fn families(request: &Request) -> TestResult<RealProviderFixtures> {
    let folder = request.cases.join("families");
    let mut members = Vec::new();
    for (family, schema) in CLIENT_FAMILIES.into_iter().zip(CLIENT_FAMILY_SCHEMAS) {
        let (case_id, oracle) = if family == "positive" {
            let case_id = format!("client-conformance-positive-{}", MODES[0]);
            (case_id, positive_record(request, MODES[0])?)
        } else {
            let oracle = fs::read(folder.join(format!("{family}.record.cbor")))?;
            (format!("client-conformance-{family}"), oracle)
        };
        members.push(RealFamilyMembers {
            case_id,
            schema: schema.to_vec(),
            payload: fs::read(folder.join(format!("{family}.payload.cbor")))?,
            evidence: EVIDENCE.to_vec(),
            oracle,
            failure_code: None,
            auxiliary_input: None,
            budget: BUDGET,
            watchdog_ms: 60_000,
            capability_ids: vec![CLIENT_CAPABILITY.to_owned()],
        });
    }
    Ok(RealProviderFixtures {
        provider_id: CLIENT_PROVIDER_ID.to_owned(),
        contract_version: CLIENT_PROVIDER_VERSION.to_owned(),
        abi_major: 1,
        abi_minor: 0,
        families: members,
    })
}

/// What the corpus sets: the families with client cases are mandatory, and the positive family
/// has one fixture for each mode.
fn selection(request: &Request, declaration_digest: [u8; 32]) -> TestResult<CorpusSelection> {
    let folder = request.cases.join("families");
    let implementation = request.implementation.implementation()?;
    let mut scopes = CLIENT_FAMILIES.map(|family| FixtureScope {
        mandatory: WITH_CASES.contains(&family),
        modes: vec![0, 1],
    });
    scopes[0].modes = vec![0];
    Ok(CorpusSelection {
        scopes,
        second: Some(SecondFixture {
            case_id: format!("client-conformance-positive-{}", MODES[1]),
            oracle: positive_record(request, MODES[1])?,
            scope: FixtureScope {
                mandatory: true,
                modes: vec![1],
            },
        }),
        subject_digest: implementation.binary_digest,
        implementation,
        normative: fs::read(folder.join("normative-requirements.md"))?,
        limitations: fs::read(folder.join("limitations.md"))?,
        independence: IndependenceRequirements {
            technical: true,
            authorship: false,
            organizational: false,
            declaration_digest,
        },
    })
}

/// The kept transcripts of the client in the mode, by case id. One that cannot be read within
/// the checker's limit is left out, and its case is not executed.
fn transcripts(request: &Request) -> TestResult<BTreeMap<String, Vec<u8>>> {
    let prefix = format!("{}.{}.", request.client, request.mode);
    let mut kept = BTreeMap::new();
    for entry in fs::read_dir(&request.transcripts)? {
        let path = entry?.path();
        let case = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .and_then(|name| name.strip_prefix(&prefix))
            .and_then(|name| name.strip_suffix(".transcript.json"));
        let read = read_bounded(&path, MAX_TRANSCRIPT_BYTES as u64).ok();
        if let Some((case, bytes)) = case.zip(read) {
            kept.insert(case.to_owned(), bytes);
        }
    }
    Ok(kept)
}

fn report(request: &Request, output: &Path) -> TestResult<String> {
    let mode = MODES
        .iter()
        .position(|mode| *mode == request.mode)
        .ok_or("the mode is not local or air-gapped")?;
    let declaration = *blake3::hash(&fs::read(&request.declaration)?).as_bytes();
    let real = families(request)?;
    let selected = selection(request, declaration)?;
    let corpus = selected_provider_corpus(
        &real,
        &selected,
        CLAIM_LAYER,
        SubjectAdapterKind::ExportedArtifact,
        u64::try_from(mode)?,
    )?;
    let evaluator = verified_evaluator_identity_with(IndependenceEvidence {
        technical_independent: true,
        authorship_independent: false,
        organizational_independent: false,
        declaration_digest: declaration,
        shared_code_audit_digest: *blake3::hash(&fs::read(&request.audit)?).as_bytes(),
        reviewer_ids: vec![request.reviewer_id.clone()],
    })?;
    let contract = read_bounded(&request.contract, MAX_CONTRACT_BYTES)?;
    let contract = GatewayContractV1::parse(&contract).map_err(|error| error.code())?;
    let transcripts = transcripts(request)?;
    let mut adapter = ClientFamilyAdapterV1 {
        contract: &contract,
        implementation_digest: corpus.subject_digest,
        transcripts: &transcripts,
    };
    let artifacts = evaluate(
        &corpus.request,
        &corpus.archive,
        &corpus.trust_policy,
        &trust_policy_operator()?,
        &evaluator,
        &[client_family_executor_v1(corpus.subject_digest)],
        &mut adapter,
    )?;
    let name = format!("{}.{}", request.client, request.mode);
    for (suffix, bytes) in [
        ("cnr1.cbor", &artifacts.report_bytes),
        ("request.cbor", &corpus.request),
        ("bundle.cfb1", &corpus.archive),
        ("trust-policy.tps1", &corpus.trust_policy),
    ] {
        fs::write(output.join(format!("{name}.{suffix}")), bytes)?;
    }
    let mut outcomes = BTreeMap::new();
    let mut failed = Vec::new();
    for case in &artifacts.report.cases {
        outcomes.insert(
            case.case_id.clone(),
            format!("{:?}", case.outcome).to_lowercase(),
        );
        let mandatory = WITH_CASES
            .iter()
            .any(|family| case.case_id.contains(&format!("-{family}")));
        if mandatory && case.outcome != CaseStatus::Pass {
            failed.push(case.case_id.clone());
        }
    }
    Ok(serde_json::json!({
        "client": request.client,
        "mode": request.mode,
        "cases": outcomes,
        "failed": failed,
    })
    .to_string())
}
