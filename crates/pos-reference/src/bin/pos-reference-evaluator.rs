//! Standalone, bounded entry point for independent black-box evaluation.

use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use pos_reference::bounded_input::{self, parse_nonzero_digest};
use pos_reference::evaluator::{evaluate, FixtureExecutorV1};
use pos_reference::evaluator_build_identity::{
    verify_evaluator_build_identity, EvaluatorBuildEvidence, EvaluatorBuildIdentityError,
};
use pos_reference::evaluator_protocol::{EvaluationRequest, IndependenceEvidence, ProtocolError};
use pos_reference::executor_declarations::{
    decode_and_verify as decode_and_verify_executors, ExecutorDeclarationError,
    MAX_DECLARATION_BYTES,
};
use pos_reference::profile::{EvaluatorHardCaps, Profile};
use pos_reference::selector::SelectorAdapter;
use pos_reference::signed_bundle::{
    preflight_signed_bundle, TrustPolicyOperatorAnchor, DEPLOYMENT_OPERATOR_ROLE,
};

const MAX_REQUEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_TRUST_POLICY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EXECUTOR_DECLARATIONS_BYTES: u64 = MAX_DECLARATION_BYTES as u64;

#[derive(Debug, thiserror::Error)]
enum CommandError {
    #[error("command arguments are invalid")]
    Arguments,
    #[error("an input artifact cannot be read within its bound")]
    Input,
    #[error("the evaluator protocol version is unsupported")]
    UnsupportedVersion,
    #[error("the evaluator identity is invalid")]
    Identity,
    #[error("independent evaluation failed")]
    Evaluation,
    #[error("bounded output failed")]
    Output,
}

trait CommandResult<T> {
    fn map_input_error(self) -> Result<T, CommandError>;
    fn map_evaluation_error(self) -> Result<T, CommandError>;
}

impl<T, E> CommandResult<T> for Result<T, E> {
    fn map_input_error(self) -> Result<T, CommandError> {
        self.map_err(|_| CommandError::Input)
    }

    fn map_evaluation_error(self) -> Result<T, CommandError> {
        self.map_err(|_| CommandError::Evaluation)
    }
}

struct Options {
    request: PathBuf,
    archive: PathBuf,
    trust_policy: TrustPolicyInput,
    executor_declarations: Option<PathBuf>,
    evaluator_evidence: EvaluatorBuildEvidence,
    declaration_digest: [u8; 32],
    shared_code_audit_digest: [u8; 32],
    reviewer_ids: Vec<String>,
    authorship_independent: bool,
    organizational_independent: bool,
}

#[derive(Default)]
struct OptionsBuilder {
    request: Option<PathBuf>,
    archive: Option<PathBuf>,
    trust_policy: TrustPolicyInputBuilder,
    executor_declarations: Option<PathBuf>,
    evaluator_evidence: EvaluatorEvidenceBuilder,
    declaration_digest: Option<[u8; 32]>,
    shared_code_audit_digest: Option<[u8; 32]>,
    reviewer_ids: Vec<String>,
    authorship_independent: bool,
    organizational_independent: bool,
}

/// The caller-selected TPS1 bytes and the caller-pinned operator that alone
/// authenticates them; the binary binds the deployment-operator role.
struct TrustPolicyInput {
    path: PathBuf,
    operator: TrustPolicyOperatorAnchor,
}

#[derive(Default)]
struct TrustPolicyInputBuilder {
    path: Option<PathBuf>,
    operator: Option<TrustPolicyOperatorAnchor>,
}

#[derive(Default)]
struct EvaluatorEvidenceBuilder {
    source: Option<PathBuf>,
    provenance: Option<PathBuf>,
}

fn main() -> Result<(), CommandError> {
    run()
}

fn run() -> Result<(), CommandError> {
    let options = parse_options(env::args_os())?;
    let request_bytes = read_bounded(&options.request, MAX_REQUEST_BYTES)?;
    let request = EvaluationRequest::from_canonical_cbor(&request_bytes).map_err(|error| {
        if error == ProtocolError::UnsupportedVersion {
            CommandError::UnsupportedVersion
        } else {
            CommandError::Input
        }
    })?;
    let trust_policy_bytes = read_bounded(&options.trust_policy.path, MAX_TRUST_POLICY_BYTES)?;
    let (mut archive, caps) =
        preflight_authenticated_archive(&options, &trust_policy_bytes, &request)?;
    let identity = verify_evaluator_build_identity(
        &options.evaluator_evidence,
        IndependenceEvidence {
            technical_independent: true,
            authorship_independent: options.authorship_independent,
            organizational_independent: options.organizational_independent,
            declaration_digest: options.declaration_digest,
            shared_code_audit_digest: options.shared_code_audit_digest,
            reviewer_ids: options.reviewer_ids.clone(),
        },
        caps.max_compression_expansion,
    )
    .map_err(|error| match error {
        EvaluatorBuildIdentityError::Input => CommandError::Input,
        EvaluatorBuildIdentityError::Invalid => CommandError::Identity,
    })?;
    let archive_bytes = read_bounded_file(&mut archive, MAX_ARCHIVE_BYTES)?;
    execute_evaluation(
        &options,
        &request_bytes,
        &archive_bytes,
        &trust_policy_bytes,
        request,
        &identity,
    )
}

fn execute_evaluation(
    options: &Options,
    request_bytes: &[u8],
    archive_bytes: &[u8],
    trust_policy_bytes: &[u8],
    request: EvaluationRequest,
    identity: &pos_reference::evaluator_build_identity::VerifiedEvaluatorBuildIdentity,
) -> Result<(), CommandError> {
    let executors = load_executor_declarations(
        options.executor_declarations.as_deref(),
        &options.trust_policy.operator,
        trust_policy_bytes,
        &request,
    )?;
    let mut adapter = SelectorAdapter::new(request).map_evaluation_error()?;
    evaluate(
        request_bytes,
        archive_bytes,
        trust_policy_bytes,
        &options.trust_policy.operator,
        identity,
        &executors,
        &mut adapter,
    )
    .map_evaluation_error()
    .and_then(write_artifacts)
}

fn load_executor_declarations(
    path: Option<&Path>,
    operator: &TrustPolicyOperatorAnchor,
    trust_policy_bytes: &[u8],
    request: &EvaluationRequest,
) -> Result<Vec<FixtureExecutorV1>, CommandError> {
    let Some(path) = path else {
        return Ok(Vec::new());
    };
    let requirement = request
        .sandbox_requirement
        .as_ref()
        .ok_or(CommandError::Evaluation)?;
    let bytes = read_bounded(path, MAX_EXECUTOR_DECLARATIONS_BYTES)?;
    let trust_policy_digest = *blake3::hash(trust_policy_bytes).as_bytes();
    decode_and_verify_executors(
        &bytes,
        operator,
        trust_policy_digest,
        requirement.sim1_digest,
    )
    .map(|verified| verified.executors)
    .map_err(|error| match error {
        ExecutorDeclarationError::InvalidEncoding
        | ExecutorDeclarationError::FieldOutOfBounds
        | ExecutorDeclarationError::NonCanonicalOrder => CommandError::Input,
        ExecutorDeclarationError::UnsupportedVersion => CommandError::UnsupportedVersion,
        ExecutorDeclarationError::DigestMismatch
        | ExecutorDeclarationError::SignatureInvalid
        | ExecutorDeclarationError::AuthorityMismatch => CommandError::Evaluation,
    })
}

fn write_artifacts(
    artifacts: pos_reference::evaluator::EvaluationArtifacts,
) -> Result<(), CommandError> {
    io::stdout()
        .lock()
        .write_all(&artifacts.report_bytes)
        .map_err(|_| CommandError::Output)?;
    if let Some(diagnostics) = artifacts.diagnostic_bytes {
        io::stderr()
            .lock()
            .write_all(&diagnostics)
            .map_err(|_| CommandError::Output)?;
    }
    Ok(())
}

fn preflight_authenticated_archive(
    options: &Options,
    trust_policy_bytes: &[u8],
    request: &EvaluationRequest,
) -> Result<(File, EvaluatorHardCaps), CommandError> {
    let mut archive = snapshot_bounded(&options.archive, MAX_ARCHIVE_BYTES)?;
    let preflight = preflight_signed_bundle(
        &mut archive,
        trust_policy_bytes,
        &options.trust_policy.operator,
        request,
    )
    .map_evaluation_error()?;
    let caps = Profile::authenticated_hard_caps(preflight.profile_bytes(), request)
        .map_evaluation_error()?;
    preflight
        .enforce_selected_caps(caps.into())
        .map_evaluation_error()?;
    Ok((archive, caps))
}

fn parse_options(arguments: impl Iterator<Item = OsString>) -> Result<Options, CommandError> {
    let mut arguments = arguments.skip(1);
    let mut builder = OptionsBuilder::default();
    while let Some(argument) = arguments.next() {
        parse_option(&mut builder, &mut arguments, &argument)?;
    }
    builder.finish()
}

fn parse_option(
    builder: &mut OptionsBuilder,
    arguments: &mut impl Iterator<Item = OsString>,
    argument: &OsString,
) -> Result<(), CommandError> {
    let argument = argument.to_str().ok_or(CommandError::Arguments)?;
    if parse_auxiliary_option(builder, arguments, argument)? {
        return Ok(());
    }
    match argument {
        "--request" => set_once(&mut builder.request, next_path(arguments)?)?,
        "--bundle" => set_once(&mut builder.archive, next_path(arguments)?)?,
        "--declaration-digest" => {
            set_once(&mut builder.declaration_digest, next_digest(arguments)?)?;
        }
        "--shared-code-audit-digest" => {
            set_once(
                &mut builder.shared_code_audit_digest,
                next_digest(arguments)?,
            )?;
        }
        "--reviewer" => builder.reviewer_ids.push(next_text(arguments)?),
        "--authorship-independent" if !builder.authorship_independent => {
            builder.authorship_independent = true;
        }
        "--organizational-independent" if !builder.organizational_independent => {
            builder.organizational_independent = true;
        }
        _ => return Err(CommandError::Arguments),
    }
    Ok(())
}

fn parse_auxiliary_option(
    builder: &mut OptionsBuilder,
    arguments: &mut impl Iterator<Item = OsString>,
    argument: &str,
) -> Result<bool, CommandError> {
    Ok(
        parse_evaluator_evidence_option(&mut builder.evaluator_evidence, arguments, argument)?
            || parse_trust_policy_option(&mut builder.trust_policy, arguments, argument)?
            || parse_executor_declarations_option(
                &mut builder.executor_declarations,
                arguments,
                argument,
            )?,
    )
}

fn parse_evaluator_evidence_option(
    builder: &mut EvaluatorEvidenceBuilder,
    arguments: &mut impl Iterator<Item = OsString>,
    argument: &str,
) -> Result<bool, CommandError> {
    match argument {
        "--evaluator-source" => {
            set_once(&mut builder.source, next_path(arguments)?)?;
            Ok(true)
        }
        "--evaluator-provenance" => {
            set_once(&mut builder.provenance, next_path(arguments)?)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn parse_trust_policy_option(
    builder: &mut TrustPolicyInputBuilder,
    arguments: &mut impl Iterator<Item = OsString>,
    argument: &str,
) -> Result<bool, CommandError> {
    match argument {
        "--trust-policy" => {
            set_once(&mut builder.path, next_path(arguments)?)?;
            Ok(true)
        }
        "--trust-policy-operator-key" => {
            set_once(&mut builder.operator, next_operator(arguments)?)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn parse_executor_declarations_option(
    slot: &mut Option<PathBuf>,
    arguments: &mut impl Iterator<Item = OsString>,
    argument: &str,
) -> Result<bool, CommandError> {
    if argument == "--executor-declarations" {
        set_once(slot, next_path(arguments)?)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

impl OptionsBuilder {
    fn finish(self) -> Result<Options, CommandError> {
        if self.reviewer_ids.is_empty()
            || self
                .reviewer_ids
                .windows(2)
                .any(|pair| pair[0].as_bytes() >= pair[1].as_bytes())
        {
            return Err(CommandError::Identity);
        }
        Ok(Options {
            request: self.request.ok_or(CommandError::Arguments)?,
            archive: self.archive.ok_or(CommandError::Arguments)?,
            trust_policy: self.trust_policy.finish()?,
            executor_declarations: self.executor_declarations,
            evaluator_evidence: self.evaluator_evidence.finish()?,
            declaration_digest: self.declaration_digest.ok_or(CommandError::Arguments)?,
            shared_code_audit_digest: self
                .shared_code_audit_digest
                .ok_or(CommandError::Arguments)?,
            reviewer_ids: self.reviewer_ids,
            authorship_independent: self.authorship_independent,
            organizational_independent: self.organizational_independent,
        })
    }
}

impl TrustPolicyInputBuilder {
    fn finish(self) -> Result<TrustPolicyInput, CommandError> {
        self.path
            .zip(self.operator)
            .map(|(path, operator)| TrustPolicyInput { path, operator })
            .ok_or(CommandError::Arguments)
    }
}

impl EvaluatorEvidenceBuilder {
    fn finish(self) -> Result<EvaluatorBuildEvidence, CommandError> {
        Ok(EvaluatorBuildEvidence::new(
            self.source.ok_or(CommandError::Arguments)?,
            self.provenance.ok_or(CommandError::Arguments)?,
        ))
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), CommandError> {
    if slot.replace(value).is_some() {
        Err(CommandError::Arguments)
    } else {
        Ok(())
    }
}

fn next_path(arguments: &mut impl Iterator<Item = OsString>) -> Result<PathBuf, CommandError> {
    next_argument(arguments).map(PathBuf::from)
}

fn next_text(arguments: &mut impl Iterator<Item = OsString>) -> Result<String, CommandError> {
    next_argument(arguments)?
        .into_string()
        .map_err(|_| CommandError::Arguments)
}

fn next_digest(arguments: &mut impl Iterator<Item = OsString>) -> Result<[u8; 32], CommandError> {
    parse_digest(&next_text(arguments)?)
}

/// Parse the caller-pinned operator key; the binary binds the only accepted role.
fn next_operator(
    arguments: &mut impl Iterator<Item = OsString>,
) -> Result<TrustPolicyOperatorAnchor, CommandError> {
    next_text(arguments).and_then(|value| {
        parse_nonzero_digest(&value)
            .ok_or(CommandError::Arguments)
            .and_then(|key| {
                TrustPolicyOperatorAnchor::new(DEPLOYMENT_OPERATOR_ROLE, key)
                    .map_err(|_| CommandError::Arguments)
            })
    })
}

fn next_argument(arguments: &mut impl Iterator<Item = OsString>) -> Result<OsString, CommandError> {
    arguments.next().ok_or(CommandError::Arguments)
}

fn parse_digest(value: &str) -> Result<[u8; 32], CommandError> {
    parse_nonzero_digest(value).ok_or(CommandError::Identity)
}

fn snapshot_bounded(path: &Path, maximum: u64) -> Result<File, CommandError> {
    bounded_input::snapshot_bounded(path, maximum).map_input_error()
}

fn read_bounded_file(file: &mut File, maximum: u64) -> Result<Vec<u8>, CommandError> {
    bounded_input::read_bounded_file(file, maximum).map_input_error()
}

fn read_bounded(path: &Path, maximum: u64) -> Result<Vec<u8>, CommandError> {
    bounded_input::read_bounded(path, maximum).map_input_error()
}
