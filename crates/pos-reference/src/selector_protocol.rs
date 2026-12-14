//! Canonical SLX1/SLY1 codec for the root selector boundary.

use std::io::{Read, Write};

#[cfg(test)]
use std::io::Cursor;

use ciborium::value::Value;

use crate::adapter_transport::{read_attempt, read_observation, write_attempt};
use crate::evaluator::{
    AdapterError, CaseAttempt, ResourceUsage, SubjectObservation, SubjectResult,
};
use crate::evaluator_protocol::{
    array, array_values, decode_canonical_with_limit, encode_with_limit, fixed_bytes, text, uint,
    EvaluationRequest, SandboxRequirement,
};
use crate::sandbox_provider_protocol::{
    AdmissionAuthority, AdmissionGrant, PayloadDescriptor, ReceiptAuthority, SandboxAuditRecord,
    SandboxExecuteRequest, SandboxLocalError, SandboxLocalErrorPhase, SandboxProviderError,
    SandboxProviderReceipt, SandboxProviderResult, SandboxTerminalOutcome,
};

const CONTROL_LIMIT: usize = 16 * 1024 * 1024;
pub(crate) const SELECTOR_INPUT_LIMIT: usize = 128 * 1024 * 1024;
const INPUT_DOMAIN: &[u8] = b"PiglorOS.SandboxInputBytes.v1\0";
#[cfg(test)]
const OUTPUT_DOMAIN: &[u8] = b"PiglorOS.SandboxOutputBytes.v1\0";

fn protocol_failure<T>(_: T) -> AdapterError {
    AdapterError::ProtocolFailure
}
const SLX1_DOMAIN: &[u8] = b"PiglorOS.SLX1.v1\0";
const SLY1_DOMAIN: &[u8] = b"PiglorOS.SLY1.v1\0";

pub(crate) struct EncodedSelectorRequest {
    pub(crate) control: Vec<u8>,
    pub(crate) attempt_stream: Vec<u8>,
    pub(crate) provider_request_id: [u8; 16],
    pub(crate) attempt_id: [u8; 16],
    pub(crate) digest: [u8; 32],
}

/// Server-owned contents of one authenticated SLX1 selector request.
///
/// This type is intentionally crate-private: only the root selector
/// composition may turn the evaluator's bytes into provider work.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DecodedSelectorRequest {
    pub(crate) provider_request_id: [u8; 16],
    pub(crate) attempt_id: [u8; 16],
    pub(crate) slx1_digest: [u8; 32],
    pub(crate) request: EvaluationRequest,
    pub(crate) attempt: CaseAttempt,
    input_length: u64,
    input_digest: [u8; 32],
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn decoded_request_for_execute_test(
    mut request: EvaluationRequest,
    mut attempt: CaseAttempt,
    execute: &SandboxExecuteRequest,
) -> DecodedSelectorRequest {
    request.request_digest = execute.authority.evr1_digest;
    request.profile_digest = execute.authority.cpf1_digest;
    request.fixture_bundle_digest = execute.authority.cfb1_digest;
    request.execution_profile_digest = execute.authority.execution_profile_digest;
    attempt.fixture_digest = execute.authority.fixture_digest;
    attempt.capability_ids.clone_from(&execute.capability_ids);
    DecodedSelectorRequest {
        provider_request_id: execute.request.request_id,
        attempt_id: execute.attempt_id,
        slx1_digest: [1; 32],
        request,
        attempt,
        input_length: execute.adapter_input.byte_length,
        input_digest: execute.adapter_input.digest,
    }
}

/// One complete server reply: canonical control followed only by SLY1 output.
pub(crate) struct EncodedSelectorReply {
    pub(crate) control: Vec<u8>,
    pub(crate) trailing: Vec<u8>,
}

/// Provider records which may be wrapped in an authenticated SLY1 reply.
#[derive(Clone, Copy)]
pub(crate) struct AuthenticatedSelectorReply<'a> {
    pub(crate) execute_request: &'a [u8],
    pub(crate) terminal: SelectorProviderTerminal<'a>,
}

/// Closed terminal alternatives for the root-owned selector reply.
#[derive(Clone, Copy)]
pub(crate) enum SelectorProviderTerminal<'a> {
    #[cfg(test)]
    Result {
        result: &'a [u8],
        grant: Option<&'a [u8]>,
        receipt: Option<&'a [u8]>,
        audit_records: &'a [Vec<u8>],
        output: Option<&'a [u8]>,
        negative_probe: [u8; 32],
    },
    StagedResult {
        result: &'a [u8],
        grant: Option<&'a [u8]>,
        receipt: Option<&'a [u8]>,
        audit_records: &'a [Vec<u8>],
        output: Option<&'a PayloadDescriptor>,
        /// The admitted HCP1's negative-probe evidence (ordinal 7), which
        /// SPR1 ordinal 21 must copy (ADR-069 R9 §4.5).
        negative_probe: [u8; 32],
    },
    Error {
        error: &'a [u8],
    },
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct DecodedSelectorReply {
    pub(crate) observation: Result<SubjectObservation, AdapterError>,
    pub(crate) provenance: Option<[u8; 32]>,
}

impl DecodedSelectorRequest {
    /// Returns the descriptor authenticated against the retained EAI1 bytes.
    ///
    /// The root composition retains the original bounded stream and passes it
    /// to the selected provider; this accessor prevents it from re-parsing or
    /// re-hashing evaluator-controlled bytes while constructing SPX1.
    #[must_use]
    pub(crate) const fn input_descriptor(&self) -> PayloadDescriptor {
        PayloadDescriptor {
            byte_length: self.input_length,
            digest: self.input_digest,
        }
    }
}

pub(crate) fn encode_request(
    request: &EvaluationRequest,
    request_bytes: &[u8],
    attempt: &CaseAttempt,
    ordinal: u16,
) -> Result<EncodedSelectorRequest, AdapterError> {
    if attempt.transport_caps.max_attempt_bytes > SELECTOR_INPUT_LIMIT as u64 {
        return Err(AdapterError::ProtocolFailure);
    }
    let mut writer = SelectorInputWriter {
        bytes: Vec::new(),
        maximum: SELECTOR_INPUT_LIMIT,
    };
    write_attempt(&mut writer, attempt).map_err(protocol_failure)?;
    let attempt_stream = writer.bytes;
    let provider_request_id = derived_id(request.request_id, ordinal);
    let attempt_id = derived_id(request.request_id, ordinal ^ 0x8000);
    let input_digest = domain_digest(INPUT_DOMAIN, &attempt_stream);
    let unsigned = Value::Array(vec![
        Value::Text("SLX1".to_owned()),
        integer(1),
        Value::Bytes(provider_request_id.to_vec()),
        Value::Bytes(attempt_id.to_vec()),
        Value::Bytes(request_bytes.to_vec()),
        descriptor(&attempt_stream, input_digest),
    ]);
    let unsigned_bytes = encode_with_limit(&unsigned, CONTROL_LIMIT).map_err(protocol_failure)?;
    let digest = domain_digest(SLX1_DOMAIN, &unsigned_bytes);
    let control = encode_with_limit(
        &Value::Array(vec![unsigned, Value::Bytes(digest.to_vec())]),
        CONTROL_LIMIT,
    )
    .map_err(protocol_failure)?;
    Ok(EncodedSelectorRequest {
        control,
        attempt_stream,
        provider_request_id,
        attempt_id,
        digest,
    })
}

/// Decode one complete SLX1 request at the root-owned selector boundary.
///
/// Every ID is recomputed from the authenticated EVR1 request, and the EAI1
/// stream is bound by both its declared length and domain-separated digest.
#[cfg(test)]
pub(crate) fn decode_request(
    control: &[u8],
    trailing: &[u8],
) -> Result<DecodedSelectorRequest, AdapterError> {
    let length = trailing.len() as u64;
    let digest = domain_digest(INPUT_DOMAIN, trailing);
    decode_staged_request(control, Cursor::new(trailing), length, digest)
}

/// Decode SLX1 control against an incrementally staged EAI1 stream.
pub(crate) fn decode_staged_request(
    control: &[u8],
    trailing: impl Read,
    input_length: u64,
    input_digest: [u8; 32],
) -> Result<DecodedSelectorRequest, AdapterError> {
    validate_selector_input_size(input_length)?;
    let value = decode_canonical_with_limit(control, CONTROL_LIMIT).map_err(protocol_failure)?;
    let wrapper = array(&value, 2).map_err(protocol_failure)?;
    let fields = array(&wrapper[0], 6).map_err(protocol_failure)?;
    if text(&fields[0]).map_err(protocol_failure)? != "SLX1"
        || uint(&fields[1]).map_err(protocol_failure)? != 1
    {
        return Err(AdapterError::ProtocolFailure);
    }
    let unsigned = encode_with_limit(&wrapper[0], CONTROL_LIMIT).map_err(protocol_failure)?;
    let slx1_digest = fixed_bytes::<32>(&wrapper[1]).map_err(protocol_failure)?;
    if slx1_digest != domain_digest(SLX1_DOMAIN, &unsigned) {
        return Err(AdapterError::ProtocolFailure);
    }
    let provider_request_id = fixed_bytes::<16>(&fields[2]).map_err(protocol_failure)?;
    let attempt_id = fixed_bytes::<16>(&fields[3]).map_err(protocol_failure)?;
    let request =
        EvaluationRequest::from_canonical_cbor(bytes(&fields[4])?).map_err(protocol_failure)?;
    let ordinal = u16::from_be_bytes([provider_request_id[14], provider_request_id[15]]);
    if provider_request_id != derived_id(request.request_id, ordinal)
        || attempt_id != derived_id(request.request_id, ordinal ^ 0x8000)
    {
        return Err(AdapterError::ProtocolFailure);
    }
    let descriptor_fields = array(&fields[5], 2).map_err(protocol_failure)?;
    if uint(&descriptor_fields[0]).map_err(protocol_failure)? != input_length
        || fixed_bytes::<32>(&descriptor_fields[1]).map_err(protocol_failure)? != input_digest
    {
        return Err(AdapterError::ProtocolFailure);
    }
    let attempt = read_attempt(trailing).map_err(protocol_failure)?;
    Ok(DecodedSelectorRequest {
        provider_request_id,
        attempt_id,
        slx1_digest,
        request,
        attempt,
        input_length,
        input_digest,
    })
}

fn validate_selector_input_size(length: u64) -> Result<(), AdapterError> {
    (length <= SELECTOR_INPUT_LIMIT as u64)
        .then_some(())
        .ok_or(AdapterError::ProtocolFailure)
}

/// Encode a canonical SLY1 reply after validating all provider records.
pub(crate) fn encode_authenticated_reply(
    request: &DecodedSelectorRequest,
    reply: AuthenticatedSelectorReply<'_>,
) -> Result<EncodedSelectorReply, AdapterError> {
    let execute = SandboxExecuteRequest::from_canonical_cbor(reply.execute_request)
        .map_err(protocol_failure)?;
    validate_execute_request(request, &execute)?;
    let (terminal_type, terminal, grant, receipt, audit_records, trailing, output_descriptor) =
        encode_terminal(request, reply.execute_request, reply.terminal)?;
    let fields = vec![
        Value::Text("SLY1".to_owned()),
        integer(1),
        Value::Bytes(request.provider_request_id.to_vec()),
        Value::Bytes(request.attempt_id.to_vec()),
        Value::Bytes(request.slx1_digest.to_vec()),
        Value::Bytes(reply.execute_request.to_vec()),
        integer(terminal_type),
        Value::Bytes(terminal),
        grant.map_or(Value::Null, |bytes| Value::Bytes(bytes.to_vec())),
        receipt.map_or(Value::Null, |bytes| Value::Bytes(bytes.to_vec())),
        Value::Array(audit_records.into_iter().map(Value::Bytes).collect()),
        output_descriptor,
    ];
    let unsigned = Value::Array(fields);
    let unsigned_bytes = encode_with_limit(&unsigned, CONTROL_LIMIT).map_err(protocol_failure)?;
    let control = encode_with_limit(
        &Value::Array(vec![
            unsigned,
            Value::Bytes(domain_digest(SLY1_DOMAIN, &unsigned_bytes).to_vec()),
        ]),
        CONTROL_LIMIT,
    )
    .map_err(protocol_failure)?;
    Ok(EncodedSelectorReply { control, trailing })
}

/// Encode one canonical unsigned SLE1 reply with no trailing payload.
pub(crate) fn encode_local_error_reply(
    error: &SandboxLocalError,
) -> Result<EncodedSelectorReply, AdapterError> {
    let operation = error
        .operation
        .map_or(Value::Null, |operation| integer(operation.wire_code()));
    let control = encode_with_limit(
        &Value::Array(vec![
            Value::Text("SLE1".to_owned()),
            integer(1),
            integer(local_phase_code(error.phase)),
            operation,
            error
                .request_id
                .map_or(Value::Null, |id| Value::Bytes(id.to_vec())),
            error
                .attempt_id
                .map_or(Value::Null, |id| Value::Bytes(id.to_vec())),
            error
                .agr1_digest
                .map_or(Value::Null, |digest| Value::Bytes(digest.to_vec())),
            integer(error.code.wire_code()),
            error
                .safe_detail
                .as_ref()
                .map_or(Value::Null, |detail| Value::Text(detail.clone())),
        ]),
        CONTROL_LIMIT,
    )
    .map_err(protocol_failure)?;
    SandboxLocalError::from_canonical_cbor(&control).map_err(protocol_failure)?;
    Ok(EncodedSelectorReply {
        control,
        trailing: Vec::new(),
    })
}

fn validate_execute_request(
    request: &DecodedSelectorRequest,
    execute: &SandboxExecuteRequest,
) -> Result<(), AdapterError> {
    if execute.request.request_id != request.provider_request_id
        || execute.attempt_id != request.attempt_id
        || execute.authority.evr1_digest != request.request.request_digest
        || execute.authority.cpf1_digest != request.request.profile_digest
        || execute.authority.cfb1_digest != request.request.fixture_bundle_digest
        || execute.authority.fixture_digest != request.attempt.fixture_digest
        || execute.authority.execution_profile_digest != request.request.execution_profile_digest
        || execute.capability_ids != request.attempt.capability_ids
        || execute.adapter_input.byte_length != request.input_length
        || execute.adapter_input.digest != request.input_digest
    {
        Err(AdapterError::ProtocolFailure)
    } else {
        Ok(())
    }
}

type EncodedTerminal<'a> = (
    u64,
    Vec<u8>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Vec<Vec<u8>>,
    Vec<u8>,
    Value,
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AdmittedOutputKind {
    Completed,
    Empty,
}

#[derive(Clone, Copy)]
enum SelectorOutput<'a> {
    #[cfg(test)]
    Bytes(&'a [u8]),
    Staged(&'a PayloadDescriptor),
}

const fn admitted_output_kind(
    outcome: SandboxTerminalOutcome,
) -> Result<AdmittedOutputKind, AdapterError> {
    match outcome {
        SandboxTerminalOutcome::Completed => Ok(AdmittedOutputKind::Completed),
        SandboxTerminalOutcome::Cancelled | SandboxTerminalOutcome::UnavailableAfterAdmission => {
            Ok(AdmittedOutputKind::Empty)
        }
        SandboxTerminalOutcome::UnavailableBeforeAdmission | SandboxTerminalOutcome::Rejected => {
            Err(AdapterError::ProtocolFailure)
        }
    }
}

fn encode_terminal<'a>(
    request: &DecodedSelectorRequest,
    execute_request: &[u8],
    terminal: SelectorProviderTerminal<'a>,
) -> Result<EncodedTerminal<'a>, AdapterError> {
    match terminal {
        SelectorProviderTerminal::Error { error } => {
            SandboxProviderError::from_canonical_cbor(error)
                .map_err(|_| AdapterError::ProtocolFailure)?;
            Ok((
                1,
                error.to_vec(),
                None,
                None,
                Vec::new(),
                Vec::new(),
                Value::Null,
            ))
        }
        #[cfg(test)]
        SelectorProviderTerminal::Result {
            result,
            grant,
            receipt,
            audit_records,
            output,
            negative_probe,
        } => encode_result_terminal(
            request,
            execute_request,
            result,
            grant,
            receipt,
            audit_records,
            output.map(SelectorOutput::Bytes),
            negative_probe,
        ),
        SelectorProviderTerminal::StagedResult {
            result,
            grant,
            receipt,
            audit_records,
            output,
            negative_probe,
        } => encode_result_terminal(
            request,
            execute_request,
            result,
            grant,
            receipt,
            audit_records,
            output.map(SelectorOutput::Staged),
            negative_probe,
        ),
    }
}

fn encode_result_terminal<'a>(
    request: &DecodedSelectorRequest,
    execute_request: &[u8],
    result_bytes: &'a [u8],
    grant_bytes: Option<&'a [u8]>,
    receipt_bytes: Option<&'a [u8]>,
    audit_records: &'a [Vec<u8>],
    output: Option<SelectorOutput<'a>>,
    negative_probe: [u8; 32],
) -> Result<EncodedTerminal<'a>, AdapterError> {
    let result =
        SandboxProviderResult::from_canonical_cbor(result_bytes).map_err(protocol_failure)?;
    if (result.request_id, result.attempt_id) != (request.provider_request_id, request.attempt_id) {
        return Err(AdapterError::ProtocolFailure);
    }
    match result.outcome {
        SandboxTerminalOutcome::Completed
        | SandboxTerminalOutcome::Cancelled
        | SandboxTerminalOutcome::UnavailableAfterAdmission => encode_admitted_result(
            execute_request,
            result_bytes,
            &result,
            grant_bytes,
            receipt_bytes,
            audit_records,
            output,
            negative_probe,
        ),
        SandboxTerminalOutcome::UnavailableBeforeAdmission | SandboxTerminalOutcome::Rejected => {
            if grant_bytes.is_some()
                || receipt_bytes.is_some()
                || !audit_records.is_empty()
                || output.is_some()
            {
                return Err(AdapterError::ProtocolFailure);
            }
            Ok((
                0,
                result_bytes.to_vec(),
                None,
                None,
                Vec::new(),
                Vec::new(),
                Value::Null,
            ))
        }
    }
}

fn encode_admitted_result<'a>(
    execute_request: &[u8],
    result_bytes: &'a [u8],
    result: &SandboxProviderResult,
    grant_bytes: Option<&'a [u8]>,
    receipt_bytes: Option<&'a [u8]>,
    audit_records: &'a [Vec<u8>],
    output: Option<SelectorOutput<'a>>,
    negative_probe: [u8; 32],
) -> Result<EncodedTerminal<'a>, AdapterError> {
    let output_kind = admitted_output_kind(result.outcome)?;
    let grant_bytes = grant_bytes.ok_or(AdapterError::ProtocolFailure)?;
    let receipt_bytes = receipt_bytes.ok_or(AdapterError::ProtocolFailure)?;
    let grant = AdmissionGrant::from_canonical_cbor(grant_bytes).map_err(protocol_failure)?;
    let receipt =
        SandboxProviderReceipt::from_canonical_cbor(receipt_bytes).map_err(protocol_failure)?;
    let audit_values = audit_records
        .iter()
        .cloned()
        .map(Value::Bytes)
        .collect::<Vec<_>>();
    validate_encoded_evidence(
        execute_request,
        &audit_values,
        result,
        &grant,
        &receipt,
        negative_probe,
    )?;
    let (trailing, output_descriptor) = match output_kind {
        AdmittedOutputKind::Completed => {
            let output = output.ok_or(AdapterError::ProtocolFailure)?;
            match output {
                #[cfg(test)]
                SelectorOutput::Bytes(output) => {
                    let length = output.len() as u64;
                    let digest = domain_digest(OUTPUT_DOMAIN, output);
                    if result.output.as_ref().is_none_or(|descriptor| {
                        descriptor.byte_length != length || descriptor.digest != digest
                    }) {
                        return Err(AdapterError::ProtocolFailure);
                    }
                    (output.to_vec(), descriptor_from_parts(length, digest))
                }
                SelectorOutput::Staged(output) => {
                    if result.output.as_ref() != Some(output) {
                        return Err(AdapterError::ProtocolFailure);
                    }
                    (
                        Vec::new(),
                        descriptor_from_parts(output.byte_length, output.digest),
                    )
                }
            }
        }
        AdmittedOutputKind::Empty => {
            if result.output.is_some() || output.is_some() {
                return Err(AdapterError::ProtocolFailure);
            }
            (Vec::new(), Value::Null)
        }
    };
    Ok((
        0,
        result_bytes.to_vec(),
        Some(grant_bytes),
        Some(receipt_bytes),
        audit_records.to_vec(),
        trailing,
        output_descriptor,
    ))
}

/// The root selector's evidence check: everything [`validate_evidence`]
/// checks, and SPR1 ordinal 21 against the admitted HCP1's ordinal 7, which
/// only the root selector holds (ADR-069 R9 §4.5).
fn validate_encoded_evidence(
    execute_request: &[u8],
    audit_values: &[Value],
    result: &SandboxProviderResult,
    grant: &AdmissionGrant,
    receipt: &SandboxProviderReceipt,
    negative_probe: [u8; 32],
) -> Result<(), AdapterError> {
    require_negative_probe(receipt, negative_probe).and_then(|()| {
        let mut fields = vec![Value::Null; 11];
        fields[5] = Value::Bytes(execute_request.to_vec());
        fields[10] = Value::Array(audit_values.to_vec());
        validate_evidence(&fields, result, grant, receipt)
    })
}

const fn local_phase_code(phase: SandboxLocalErrorPhase) -> u64 {
    match phase {
        SandboxLocalErrorPhase::BeforeSpx1 => 0,
        SandboxLocalErrorPhase::AfterSpx1BeforeAdmission => 1,
        SandboxLocalErrorPhase::AfterAdmission => 2,
    }
}

/// Expected authority digests checked against `SPX1` when decoding `SLY1`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReplyAuthorityBinding<'a> {
    pub(crate) evr1_digest: [u8; 32],
    pub(crate) sandbox_requirement: Option<&'a SandboxRequirement>,
}

#[cfg(test)]
pub(crate) fn decode_reply(
    control: &[u8],
    trailing: &[u8],
    request: &EncodedSelectorRequest,
    evr1_digest: [u8; 32],
    output_limit: u64,
) -> Result<DecodedSelectorReply, AdapterError> {
    decode_reply_with_requirement(control, trailing, request, evr1_digest, None, output_limit)
}

#[cfg(test)]
pub(crate) fn decode_reply_with_requirement(
    control: &[u8],
    trailing: &[u8],
    request: &EncodedSelectorRequest,
    evr1_digest: [u8; 32],
    sandbox_requirement: Option<&SandboxRequirement>,
    output_limit: u64,
) -> Result<DecodedSelectorReply, AdapterError> {
    let length = trailing.len() as u64;
    let digest = domain_digest(OUTPUT_DOMAIN, trailing);
    decode_staged_reply(
        control,
        Cursor::new(trailing),
        length,
        digest,
        request,
        ReplyAuthorityBinding {
            evr1_digest,
            sandbox_requirement,
        },
        output_limit,
    )
}

/// Decode SLY1 control against an incrementally staged EAO1 stream.
pub(crate) fn decode_staged_reply(
    control: &[u8],
    trailing: impl Read,
    trailing_length: u64,
    trailing_digest: [u8; 32],
    request: &EncodedSelectorRequest,
    authority: ReplyAuthorityBinding<'_>,
    output_limit: u64,
) -> Result<DecodedSelectorReply, AdapterError> {
    let value = decode_canonical_with_limit(control, CONTROL_LIMIT)
        .map_err(|_| AdapterError::ProtocolFailure)?;
    if is_magic(&value, "SLE1") {
        return decode_local_reply(control, trailing_length, request);
    }
    decode_authenticated_reply(
        &value,
        trailing,
        trailing_length,
        trailing_digest,
        request,
        authority,
        output_limit,
    )
}

/// Whether a framed SLY1 reply carries admission evidence whose trailing bytes
/// must not be downgraded to an ordinary transport failure.
pub(crate) fn reply_carries_admission_evidence(control: &[u8]) -> bool {
    let Ok(value) = decode_canonical_with_limit(control, CONTROL_LIMIT) else {
        return false;
    };
    let Ok(wrapper) = array(&value, 2) else {
        return false;
    };
    let Ok(fields) = array(&wrapper[0], 12) else {
        return false;
    };
    matches!(text(&fields[0]), Ok("SLY1")) && fields_indicate_post_admission(fields)
}

fn decode_local_reply(
    control: &[u8],
    trailing_length: u64,
    request: &EncodedSelectorRequest,
) -> Result<DecodedSelectorReply, AdapterError> {
    if trailing_length != 0 {
        return Err(AdapterError::ProtocolFailure);
    }
    let local = decode_request_bound_local_error(control, request)?;
    let error = if local.phase == SandboxLocalErrorPhase::AfterAdmission {
        AdapterError::AuthenticatedEvidenceFailure
    } else {
        AdapterError::Unavailable
    };
    Ok(DecodedSelectorReply {
        observation: Err(error),
        provenance: None,
    })
}

fn decode_request_bound_local_error(
    control: &[u8],
    request: &EncodedSelectorRequest,
) -> Result<SandboxLocalError, AdapterError> {
    let local = SandboxLocalError::from_canonical_cbor(control)
        .map_err(|_| AdapterError::ProtocolFailure)?;
    require_matching_local_identity(local.request_id, request.provider_request_id)?;
    require_matching_local_identity(local.attempt_id, request.attempt_id)?;
    Ok(local)
}

fn require_matching_local_identity(
    actual: Option<[u8; 16]>,
    expected: [u8; 16],
) -> Result<(), AdapterError> {
    if actual.is_none_or(|actual| actual == expected) {
        Ok(())
    } else {
        Err(AdapterError::ProtocolFailure)
    }
}

fn decode_authenticated_reply(
    value: &Value,
    mut trailing: impl Read,
    trailing_length: u64,
    trailing_digest: [u8; 32],
    request: &EncodedSelectorRequest,
    authority: ReplyAuthorityBinding<'_>,
    output_limit: u64,
) -> Result<DecodedSelectorReply, AdapterError> {
    let wrapper = array(value, 2).map_err(|_| AdapterError::ProtocolFailure)?;
    let fields = array(&wrapper[0], 12).map_err(|_| AdapterError::ProtocolFailure)?;
    let has_admission_evidence = fields_indicate_post_admission(fields);
    let decoded = (|| {
        if text(&fields[0]).map_err(protocol_failure)? != "SLY1"
            || uint(&fields[1]).map_err(protocol_failure)? != 1
            || fixed_bytes::<16>(&fields[2]).map_err(protocol_failure)?
                != request.provider_request_id
            || fixed_bytes::<16>(&fields[3]).map_err(protocol_failure)? != request.attempt_id
            || fixed_bytes::<32>(&fields[4]).map_err(protocol_failure)? != request.digest
        {
            return Err(AdapterError::ProtocolFailure);
        }
        let unsigned = encode_with_limit(&wrapper[0], CONTROL_LIMIT).map_err(protocol_failure)?;
        if fixed_bytes::<32>(&wrapper[1]).map_err(protocol_failure)?
            != domain_digest(SLY1_DOMAIN, &unsigned)
        {
            return Err(AdapterError::ProtocolFailure);
        }
        let attempt_stream_length = request.attempt_stream.len() as u64;
        let spx = SandboxExecuteRequest::from_canonical_cbor(bytes(&fields[5])?)
            .map_err(protocol_failure)?;
        if !spx_matches_request(&spx, request, authority, attempt_stream_length) {
            return Err(AdapterError::ProtocolFailure);
        }
        match uint(&fields[6]).map_err(|_| AdapterError::ProtocolFailure)? {
            0 => decode_staged_provider_result(
                fields,
                &mut trailing,
                trailing_length,
                trailing_digest,
                request,
                output_limit,
            ),
            1 => {
                let error = SandboxProviderError::from_canonical_cbor(bytes(&fields[7])?)
                    .map_err(|_| AdapterError::ProtocolFailure)?;
                if error.operation.is_some_and(|operation| operation != 1)
                    || error
                        .request_id
                        .is_some_and(|id| id != spx.request.request_id)
                    || error
                        .request_digest
                        .is_some_and(|digest| digest != spx.request_digest)
                    || error.attempt_id.is_some_and(|id| id != spx.attempt_id)
                {
                    return Err(AdapterError::ProtocolFailure);
                }
                require_absent_evidence_length(fields, trailing_length)?;
                Ok(DecodedSelectorReply {
                    observation: Err(AdapterError::ProtocolFailure),
                    provenance: None,
                })
            }
            _ => Err(AdapterError::ProtocolFailure),
        }
    })();
    decoded.map_err(|error| close_reply_error(has_admission_evidence, error))
}

fn spx_matches_request(
    spx: &SandboxExecuteRequest,
    request: &EncodedSelectorRequest,
    authority: ReplyAuthorityBinding<'_>,
    attempt_stream_length: u64,
) -> bool {
    spx.request.request_id == request.provider_request_id
        && spx.attempt_id == request.attempt_id
        && spx.authority.evr1_digest == authority.evr1_digest
        && spx.adapter_input.digest == domain_digest(INPUT_DOMAIN, &request.attempt_stream)
        && spx.adapter_input.byte_length == attempt_stream_length
        && authority.sandbox_requirement.is_none_or(|requirement| {
            spx.authority.sim1_digest == requirement.sim1_digest
                && spx.authority.lps1_digest == requirement.lps1_digest
                && spx.authority.apt1_digest == requirement.apt1_digest
        })
}

fn decode_staged_provider_result(
    fields: &[Value],
    trailing: &mut impl Read,
    trailing_length: u64,
    trailing_digest: [u8; 32],
    request: &EncodedSelectorRequest,
    output_limit: u64,
) -> Result<DecodedSelectorReply, AdapterError> {
    let result_bytes = bytes(&fields[7]).map_err(|_| {
        if fields[8] != Value::Null || fields[9] != Value::Null {
            AdapterError::AuthenticatedEvidenceFailure
        } else {
            AdapterError::ProtocolFailure
        }
    })?;
    let result = SandboxProviderResult::from_canonical_cbor(result_bytes).map_err(|_| {
        if fields[8] != Value::Null || fields[9] != Value::Null {
            AdapterError::AuthenticatedEvidenceFailure
        } else {
            AdapterError::ProtocolFailure
        }
    })?;
    let post_admission = matches!(
        result.outcome,
        SandboxTerminalOutcome::Completed
            | SandboxTerminalOutcome::Cancelled
            | SandboxTerminalOutcome::UnavailableAfterAdmission
    );
    let request_id_matches = result.request_id == request.provider_request_id;
    let attempt_id_matches = result.attempt_id == request.attempt_id;
    if !request_id_matches || !attempt_id_matches {
        return Err(if post_admission {
            AdapterError::AuthenticatedEvidenceFailure
        } else {
            AdapterError::ProtocolFailure
        });
    }
    let decoded = match result.outcome {
        SandboxTerminalOutcome::Completed
        | SandboxTerminalOutcome::Cancelled
        | SandboxTerminalOutcome::UnavailableAfterAdmission => (|| {
            let grant = AdmissionGrant::from_canonical_cbor(required_bytes(&fields[8])?)
                .map_err(|_| AdapterError::ProtocolFailure)?;
            let receipt = SandboxProviderReceipt::from_canonical_cbor(required_bytes(&fields[9])?)
                .map_err(|_| AdapterError::ProtocolFailure)?;
            validate_evidence(fields, &result, &grant, &receipt)?;
            let observation = if result.outcome == SandboxTerminalOutcome::Completed {
                let descriptor = validate_staged_output_descriptor(
                    &fields[11],
                    trailing_length,
                    trailing_digest,
                )?;
                if result.output.as_ref() != Some(&descriptor) {
                    return Err(AdapterError::ProtocolFailure);
                }
                read_observation(trailing, output_limit)
                    .map_err(|_| AdapterError::ProtocolFailure)?
            } else {
                if fields[11] != Value::Null || trailing_length != 0 {
                    return Err(AdapterError::ProtocolFailure);
                }
                SubjectObservation {
                    result: SubjectResult::Unavailable,
                    usage: ResourceUsage::default(),
                }
            };
            Ok(DecodedSelectorReply {
                observation: Ok(observation),
                provenance: Some(receipt.receipt_digest()),
            })
        })(),
        SandboxTerminalOutcome::UnavailableBeforeAdmission | SandboxTerminalOutcome::Rejected => {
            require_absent_evidence_length(fields, trailing_length)?;
            Ok(DecodedSelectorReply {
                observation: Ok(SubjectObservation {
                    result: SubjectResult::Unavailable,
                    usage: ResourceUsage::default(),
                }),
                provenance: None,
            })
        }
    };
    decoded.map_err(|error| close_reply_error(post_admission, error))
}

const fn close_reply_error(post_admission: bool, error: AdapterError) -> AdapterError {
    if post_admission {
        AdapterError::AuthenticatedEvidenceFailure
    } else {
        error
    }
}

fn fields_indicate_post_admission(fields: &[Value]) -> bool {
    if fields[8] != Value::Null || fields[9] != Value::Null {
        return true;
    }
    bytes(&fields[7])
        .ok()
        .and_then(|result| SandboxProviderResult::from_canonical_cbor(result).ok())
        .is_some_and(|result| {
            matches!(
                result.outcome,
                SandboxTerminalOutcome::Completed
                    | SandboxTerminalOutcome::Cancelled
                    | SandboxTerminalOutcome::UnavailableAfterAdmission
            )
        })
}

fn validate_evidence(
    fields: &[Value],
    result: &SandboxProviderResult,
    grant: &AdmissionGrant,
    receipt: &SandboxProviderReceipt,
) -> Result<(), AdapterError> {
    let spx = SandboxExecuteRequest::from_canonical_cbor(bytes(&fields[5])?)
        .map_err(|_| AdapterError::ProtocolFailure)?;
    let expected_grant_authority = AdmissionAuthority {
        evr1_digest: spx.authority.evr1_digest,
        fixture_contract_digest: spx.authority.fixture_contract_digest,
        fixture_digest: spx.authority.fixture_digest,
        execution_profile_digest: spx.authority.execution_profile_digest,
        lps1_digest: spx.authority.lps1_digest,
        sim1_digest: spx.authority.sim1_digest,
        apt1_digest: spx.authority.apt1_digest,
        trs1_digest: spx.authority.trs1_digest,
        rvs1_digest: spx.authority.rvs1_digest,
        spm1_digest: spx.authority.spm1_digest,
        pcf1_digest: spx.authority.pcf1_digest,
        pcr1_digest: spx.authority.pcr1_digest,
        hcp1_digest: spx.authority.hcp1_digest,
    };
    let expected_receipt_authority = ReceiptAuthority {
        agr1_digest: grant.grant_digest(),
        spm1_digest: grant.authority.spm1_digest,
        provider_binary_digest: receipt.authority.provider_binary_digest,
        lps1_digest: grant.authority.lps1_digest,
        sim1_digest: grant.authority.sim1_digest,
        apt1_digest: grant.authority.apt1_digest,
        trs1_digest: grant.authority.trs1_digest,
        rvs1_digest: grant.authority.rvs1_digest,
    };
    if !evidence_relations_hold(
        (result, grant, receipt),
        &spx,
        (&expected_grant_authority, &expected_receipt_authority),
    ) {
        return Err(AdapterError::ProtocolFailure);
    }
    result
        .validate_receipt_lifecycle(receipt)
        .map_err(|_| AdapterError::ProtocolFailure)?;
    let records = array_values(&fields[10]).map_err(|_| AdapterError::ProtocolFailure)?;
    if records.is_empty() || records.len() > 256 {
        return Err(AdapterError::ProtocolFailure);
    }
    let mut previous = None;
    for (index, value) in records.iter().enumerate() {
        let record = SandboxAuditRecord::from_canonical_cbor(bytes(value)?)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        if record.attempt_id != result.attempt_id
            || record.sequence != index as u64
            || record.previous_digest != previous
            || record.runtime_attestation_key_id != result.runtime_attestation_key_id
            || result.operational_events.get(index) != Some(&record.event_code)
            || !audit_authority_matches(&record, receipt)
        {
            return Err(AdapterError::ProtocolFailure);
        }
        previous = Some(record.record_digest);
    }
    if previous != Some(receipt.sau1_digest) || records.len() != result.operational_events.len() {
        return Err(AdapterError::ProtocolFailure);
    }
    Ok(())
}

/// The SPY1, AGR1 and SPR1 agree with one another and with the SPX1.
fn evidence_relations_hold(
    (result, grant, receipt): (
        &SandboxProviderResult,
        &AdmissionGrant,
        &SandboxProviderReceipt,
    ),
    spx: &SandboxExecuteRequest,
    (expected_grant, expected_receipt): (&AdmissionAuthority, &ReceiptAuthority),
) -> bool {
    result_matches_evidence(result, grant, receipt)
        && grant_matches_execute_request(grant, spx, expected_grant)
        && receipt_matches_grant(receipt, grant, expected_receipt)
        && transcripts_fit_plans(receipt, spx)
}

fn result_matches_evidence(
    result: &SandboxProviderResult,
    grant: &AdmissionGrant,
    receipt: &SandboxProviderReceipt,
) -> bool {
    grant.request_id == result.request_id
        && grant.attempt_id == result.attempt_id
        && receipt.attempt_id == result.attempt_id
        && result.agr1_digest == Some(grant.grant_digest())
        && result.spr1_digest == Some(receipt.receipt_digest())
        && grant.runtime_attestation_key_id == receipt.runtime_attestation_key_id
        && receipt.runtime_attestation_key_id == result.runtime_attestation_key_id
}

fn grant_matches_execute_request(
    grant: &AdmissionGrant,
    spx: &SandboxExecuteRequest,
    expected_authority: &AdmissionAuthority,
) -> bool {
    grant.authority == *expected_authority
        && grant.input_digest == spx.adapter_input.digest
        && grant.exchange_plan_digests
            == spx
                .network_plans
                .iter()
                .map(|plan| plan.plan_digest)
                .collect::<Vec<_>>()
        && grant.expected_launch_policy_digest == spx.authority.lps1_digest
}

/// A receipt binds no more NXT1 digests than planned exchanges, and none
/// before the release (ADR-069 R16 N13).
///
/// No exchange can happen before `release1-digest` is bound: the residual
/// clause of R16 §3.3 change C. The check is mode-independent, so it is
/// stricter than R16 requires for the non-Local modes without a replay source.
/// 1492-b (R16 §7) owns the checks for non-empty plans.
fn transcripts_fit_plans(receipt: &SandboxProviderReceipt, spx: &SandboxExecuteRequest) -> bool {
    // With a release bound, every planned exchange may have a transcript;
    // without one, none may.
    let planned = receipt
        .release1_digest
        .map_or(0, |_| spx.network_plans.len());
    receipt.network_transcript_digests.len() <= planned
}

fn receipt_matches_grant(
    receipt: &SandboxProviderReceipt,
    grant: &AdmissionGrant,
    expected_authority: &ReceiptAuthority,
) -> bool {
    receipt.authority.agr1_digest == grant.grant_digest()
        && receipt.authority == *expected_authority
        && receipt.trust_epoch == grant.trust_epoch
        && receipt.revocation_epoch == grant.revocation_epoch
        && receipt.policy_epoch == grant.policy_epoch
        && receipt.hcp1_digest == grant.authority.hcp1_digest
        && receipt.elm1_digest == grant.elm1_digest
}

/// SPR1 ordinal 21 is the admitted HCP1's ordinal 7, byte for byte.
fn require_negative_probe(
    receipt: &SandboxProviderReceipt,
    negative_probe: [u8; 32],
) -> Result<(), AdapterError> {
    if receipt.negative_probe_evidence == negative_probe {
        Ok(())
    } else {
        Err(AdapterError::ProtocolFailure)
    }
}

fn audit_authority_matches(record: &SandboxAuditRecord, receipt: &SandboxProviderReceipt) -> bool {
    let grant = receipt.authority.agr1_digest;
    let observed = receipt.kernel_observation_evidence;
    let expected = match record.event_code {
        0..=10 => Some(vec![
            grant,
            receipt.elm1_digest,
            receipt.termination_evidence,
        ]),
        11 => receipt
            .ready1_digest
            .map(|ready| vec![grant, ready, observed]),
        12 => receipt
            .ready1_digest
            .zip(receipt.release1_digest)
            .map(|(ready, release)| vec![grant, ready, release, observed]),
        13 => receipt
            .ready1_digest
            .filter(|_| receipt.release1_digest.is_none())
            .map(|ready| vec![grant, ready, observed]),
        _ => None,
    };
    expected.is_some_and(|expected| expected == record.authority_digests)
}

fn validate_staged_output_descriptor(
    value: &Value,
    trailing_length: u64,
    trailing_digest: [u8; 32],
) -> Result<PayloadDescriptor, AdapterError> {
    let fields = array(value, 2).map_err(|_| AdapterError::ProtocolFailure)?;
    let length = uint(&fields[0]).map_err(|_| AdapterError::ProtocolFailure)?;
    let digest = fixed_bytes::<32>(&fields[1]).map_err(|_| AdapterError::ProtocolFailure)?;
    if length != trailing_length || digest != trailing_digest {
        return Err(AdapterError::ProtocolFailure);
    }
    Ok(PayloadDescriptor {
        byte_length: length,
        digest,
    })
}

fn require_absent_evidence_length(
    fields: &[Value],
    trailing_length: u64,
) -> Result<(), AdapterError> {
    if fields[8] != Value::Null
        || fields[9] != Value::Null
        || !array_values(&fields[10])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .is_empty()
        || fields[11] != Value::Null
        || trailing_length != 0
    {
        Err(AdapterError::ProtocolFailure)
    } else {
        Ok(())
    }
}

#[cfg(test)]
fn decode_provider_result(
    fields: &[Value],
    trailing: &[u8],
    request: &EncodedSelectorRequest,
    output_limit: u64,
) -> Result<DecodedSelectorReply, AdapterError> {
    decode_staged_provider_result(
        fields,
        &mut Cursor::new(trailing),
        trailing.len() as u64,
        domain_digest(OUTPUT_DOMAIN, trailing),
        request,
        output_limit,
    )
}

#[cfg(test)]
fn validate_output_descriptor(
    value: &Value,
    trailing: &[u8],
) -> Result<PayloadDescriptor, AdapterError> {
    validate_staged_output_descriptor(
        value,
        trailing.len() as u64,
        domain_digest(OUTPUT_DOMAIN, trailing),
    )
}

#[cfg(test)]
fn require_absent_evidence(fields: &[Value], trailing: &[u8]) -> Result<(), AdapterError> {
    require_absent_evidence_length(fields, trailing.len() as u64)
}

fn derived_id(mut namespace: [u8; 16], ordinal: u16) -> [u8; 16] {
    namespace[14..].copy_from_slice(&ordinal.to_be_bytes());
    namespace
}

fn descriptor(payload: &[u8], digest: [u8; 32]) -> Value {
    descriptor_from_parts(payload.len() as u64, digest)
}

fn descriptor_from_parts(length: u64, digest: [u8; 32]) -> Value {
    Value::Array(vec![integer(length), Value::Bytes(digest.to_vec())])
}

struct SelectorInputWriter {
    bytes: Vec<u8>,
    maximum: usize,
}

impl Write for SelectorInputWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.maximum.saturating_sub(self.bytes.len()) {
            return Err(std::io::Error::other(
                "selector input exceeds its byte limit",
            ));
        }
        self.bytes
            .try_reserve_exact(bytes.len())
            .map_err(std::io::Error::other)?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn domain_digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

fn integer(value: u64) -> Value {
    Value::Integer(value.into())
}

fn bytes(value: &Value) -> Result<&[u8], AdapterError> {
    match value {
        Value::Bytes(bytes) => Ok(bytes),
        _ => Err(AdapterError::ProtocolFailure),
    }
}

fn required_bytes(value: &Value) -> Result<&[u8], AdapterError> {
    let bytes = bytes(value)?;
    (!bytes.is_empty())
        .then_some(bytes)
        .ok_or(AdapterError::ProtocolFailure)
}

fn is_magic(value: &Value, magic: &str) -> bool {
    array_values(value)
        .ok()
        .and_then(|fields| fields.first())
        .and_then(|field| text(field).ok())
        == Some(magic)
}

/// Build SPX1 only from an independently resolved installed case.
pub(crate) fn execute_request_for_case(
    admitted: &crate::selector::installation::authority::AdmittedSelectorProvider,
    evaluation: &EvaluationRequest,
    resolved: &crate::selector::installation::ResolvedInstalledCase,
    input: PayloadDescriptor,
    ordinal: u16,
    nonce: [u8; 16],
) -> Result<SandboxExecuteRequest, crate::selector::InstallationError> {
    use crate::sandbox_provider_protocol::{ExecuteAuthority, RequestAuthority};
    let invalid = |_| crate::selector::InstallationError::ArtifactInvalid;
    let requirement = evaluation
        .sandbox_requirement
        .as_ref()
        .ok_or(crate::selector::InstallationError::ArtifactInvalid)?;
    let bootstrap = admitted.bootstrap();
    let provider = admitted.provider();
    let authority = ExecuteAuthority {
        evr1_digest: evaluation.request_digest,
        cpf1_digest: resolved.profile_digest(),
        cfb1_digest: resolved.bundle_digest(),
        fixture_contract_digest: resolved.fixture_contract_digest(),
        fixture_digest: resolved.attempt().fixture_digest,
        execution_profile_digest: evaluation.execution_profile_digest,
        lps1_digest: requirement.lps1_digest,
        sim1_digest: requirement.sim1_digest,
        apt1_digest: requirement.apt1_digest,
        trs1_digest: bootstrap.trust().snapshot_digest(),
        rvs1_digest: bootstrap.revocation().snapshot_digest(),
        spm1_digest: provider.manifest().manifest_digest,
        pcf1_digest: provider.manifest().pcf1_digest,
        pcr1_digest: provider.conformance_report().report_digest,
        hcp1_digest: provider.host_profile().profile_digest,
    };
    SandboxExecuteRequest::for_selector(
        RequestAuthority {
            request_id: derived_id(evaluation.request_id, ordinal),
            apt1_digest: requirement.apt1_digest,
            policy_epoch: requirement.policy_epoch,
            nonce,
        },
        derived_id(evaluation.request_id, ordinal ^ 0x8000),
        authority,
        resolved.attempt().capability_ids.clone(),
        input,
        Vec::new(),
    )
    .map_err(invalid)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::collections::HashSet;

    use crate::adapter_transport::write_observation;
    use crate::evaluator::{AttemptArtifact, AttemptTransportCaps};
    use crate::evaluator_domain::{ClaimLayer, ExecutionMode, FixtureFamily};
    use crate::evaluator_protocol::{ImplementationIdentity, OutputCapability, SubjectAdapterKind};
    use crate::profile::DeterministicBudget;
    use crate::sandbox_provider_protocol::{
        NetworkExchangePlan, SandboxLocalErrorCode, SandboxLocalErrorPhase,
        SandboxProviderOperation,
    };

    use super::*;

    /// The admitted HCP1 ordinal 7 that the test SPR1 ordinal 21 copies.
    const TEST_NEGATIVE_PROBE: [u8; 32] = [75; 32];

    #[test]
    fn execute_record_construction_preserves_the_full_ordinal_mapping(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (evaluation, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let nonce = crate::selector::installation::authority::fresh_selector_id()?;
        // This tests record construction, not high-ordinal admission of the
        // small fixture corpus. The wire mapping covers the complete u16 range.
        for (ordinal, attempt_suffix) in [(0, 0x8000), (7, 0x8007), (0x8000, 0), (u16::MAX, 0x7fff)]
        {
            let request = execute_request_for_case(
                &admitted,
                &evaluation,
                &resolved,
                PayloadDescriptor {
                    byte_length: 1,
                    digest: [1; 32],
                },
                ordinal,
                nonce,
            )?;
            assert_eq!(
                &request.request.request_id[..14],
                &evaluation.request_id[..14]
            );
            assert_eq!(&request.request.request_id[14..], &ordinal.to_be_bytes());
            assert_eq!(&request.attempt_id[..14], &evaluation.request_id[..14]);
            assert_eq!(&request.attempt_id[14..], &u16::to_be_bytes(attempt_suffix));
        }
        Ok(())
    }

    #[test]
    fn execute_construction_requires_sandbox_authority_and_a_valid_nonce(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (mut evaluation, admitted, resolved) =
            crate::selector::installation::tests::root_selector_fixture()?;
        let input = PayloadDescriptor {
            byte_length: 1,
            digest: [1; 32],
        };
        assert!(execute_request_for_case(
            &admitted,
            &evaluation,
            &resolved,
            input.clone(),
            0,
            [0; 16]
        )
        .is_err());
        evaluation.sandbox_requirement = None;
        assert!(
            execute_request_for_case(&admitted, &evaluation, &resolved, input, 0, [1; 16]).is_err()
        );
        Ok(())
    }

    #[test]
    fn reply_error_closure_preserves_only_pre_admission_failures() {
        assert_eq!(
            close_reply_error(false, AdapterError::ProtocolFailure),
            AdapterError::ProtocolFailure
        );
        assert_eq!(
            close_reply_error(true, AdapterError::ProtocolFailure),
            AdapterError::AuthenticatedEvidenceFailure
        );
    }

    fn request() -> EvaluationRequest {
        EvaluationRequest {
            request_id: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0],
            profile_digest: [2; 32],
            fixture_bundle_digest: [3; 32],
            subject_adapter: SubjectAdapterKind::PublicPluginProtocol,
            subject_artifact_digest: [4; 32],
            implementation: ImplementationIdentity {
                implementation_id: "subject".to_owned(),
                source_digest: [5; 32],
                build_digest: [6; 32],
                binary_digest: [7; 32],
                public_contract_digest: [8; 32],
                organization_id: None,
            },
            execution_profile_digest: [9; 32],
            trust_policy_snapshot_digest: [10; 32],
            output_capability: OutputCapability {
                capability_digest: [11; 32],
                report_bytes_limit: 1,
                diagnostic_bytes_limit: 0,
            },
            evaluator_protocol_digest: [12; 32],
            evaluator_hard_caps_digest: [13; 32],
            sandbox_requirement: None,
            request_digest: [14; 32],
        }
    }

    fn canonical_request() -> Result<EvaluationRequest, AdapterError> {
        let mut request = request();
        request.output_capability.capability_digest = request
            .expected_output_capability_digest()
            .map_err(|_| AdapterError::ProtocolFailure)?;
        request.request_digest = request
            .digest()
            .map_err(|_| AdapterError::ProtocolFailure)?;
        Ok(request)
    }

    fn attempt() -> CaseAttempt {
        let artifact = |bytes: Vec<u8>| AttemptArtifact {
            digest: *blake3::hash(&bytes).as_bytes(),
            bytes,
        };
        CaseAttempt {
            case_id: "case".to_owned(),
            claim_layer: ClaimLayer::ReplayConformance,
            family: FixtureFamily::Denied,
            mode: ExecutionMode::AirGapped,
            fixture_digest: [15; 32],
            schema: artifact(vec![1]),
            payload: artifact(vec![2]),
            auxiliary: Vec::new(),
            budget: DeterministicBudget {
                memory_bytes: 1,
                cpu_fuel: 1,
                host_calls: 1,
                event_count: 1,
                output_bytes: 1024,
                storage_bytes: 1,
                execution_steps: 1,
                simulation_time_ns: 1,
            },
            watchdog_ms: 100,
            network_allowed: false,
            capability_ids: vec!["execute".to_owned()],
            transport_caps: AttemptTransportCaps {
                max_member_bytes: 1024,
                max_attempt_bytes: 4096,
            },
        }
    }

    #[test]
    fn case_ordinal_ids_are_injective_across_the_complete_namespace() {
        let namespace = request().request_id;
        let mut provider = HashSet::new();
        let mut attempts = HashSet::new();
        for ordinal in 0..=u16::MAX {
            assert!(provider.insert(derived_id(namespace, ordinal)));
            assert!(attempts.insert(derived_id(namespace, ordinal ^ 0x8000)));
        }
        assert_eq!(provider.len(), usize::from(u16::MAX) + 1);
        assert_eq!(attempts.len(), usize::from(u16::MAX) + 1);
    }

    #[test]
    fn admitted_output_kind_rejects_pre_admission_outcomes() {
        assert_eq!(
            admitted_output_kind(SandboxTerminalOutcome::Completed),
            Ok(AdmittedOutputKind::Completed)
        );
        for outcome in [
            SandboxTerminalOutcome::Cancelled,
            SandboxTerminalOutcome::UnavailableAfterAdmission,
        ] {
            assert_eq!(admitted_output_kind(outcome), Ok(AdmittedOutputKind::Empty));
        }
        for outcome in [
            SandboxTerminalOutcome::UnavailableBeforeAdmission,
            SandboxTerminalOutcome::Rejected,
        ] {
            assert_eq!(
                admitted_output_kind(outcome),
                Err(AdapterError::ProtocolFailure)
            );
        }
    }

    #[test]
    fn selector_input_ceiling_rejects_untranslated_caps_before_encoding() {
        let mut attempt = attempt();
        attempt.transport_caps.max_attempt_bytes = SELECTOR_INPUT_LIMIT as u64;
        assert!(encode_request(&request(), b"evr1", &attempt, 0).is_ok());
        attempt.transport_caps.max_attempt_bytes += 1;
        assert_eq!(
            encode_request(&request(), b"evr1", &attempt, 0).map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );
    }

    #[test]
    fn selector_input_writer_stops_before_materializing_an_oversized_stream(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let attempt = attempt();
        let encoded = encode_request(&request(), b"evr1", &attempt, 0)?;
        let mut exact = SelectorInputWriter {
            bytes: Vec::new(),
            maximum: encoded.attempt_stream.len(),
        };
        write_attempt(&mut exact, &attempt)?;
        assert_eq!(exact.bytes, encoded.attempt_stream);
        assert!(exact.write_all(&[0]).is_err());
        assert_eq!(exact.bytes, encoded.attempt_stream);

        let mut bounded = SelectorInputWriter {
            bytes: Vec::new(),
            maximum: encoded.attempt_stream.len() - 1,
        };
        assert!(write_attempt(&mut bounded, &attempt).is_err());
        assert!(bounded.bytes.len() <= bounded.maximum);
        assert!(bounded.bytes.capacity() <= bounded.maximum);
        Ok(())
    }

    #[test]
    fn slx1_binds_exact_request_attempt_and_stream() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 7)?;
        assert_eq!(&encoded.provider_request_id[14..], &7_u16.to_be_bytes());
        assert_eq!(&encoded.attempt_id[14..], &(7_u16 ^ 0x8000).to_be_bytes());
        let value = decode_canonical_with_limit(&encoded.control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array(&value, 2).map_err(|_| AdapterError::ProtocolFailure)?;
        let fields = array(&wrapper[0], 6).map_err(|_| AdapterError::ProtocolFailure)?;
        assert_eq!(bytes(&fields[4])?, b"evr1");
        assert!(!encoded.attempt_stream.is_empty());
        assert_eq!(
            fixed_bytes::<32>(&wrapper[1]).map_err(|_| AdapterError::ProtocolFailure)?,
            encoded.digest
        );
        Ok(())
    }

    #[test]
    fn server_decodes_only_the_exact_bound_slx1_request() -> Result<(), AdapterError> {
        assert_eq!(protocol_failure(()), AdapterError::ProtocolFailure);
        let input_limit = u64::try_from(SELECTOR_INPUT_LIMIT).map_err(protocol_failure)?;
        assert_eq!(validate_selector_input_size(input_limit), Ok(()));
        assert_eq!(
            validate_selector_input_size(input_limit + 1),
            Err(AdapterError::ProtocolFailure)
        );
        let original_request = canonical_request()?;
        let original_attempt = attempt();
        let request_bytes = original_request
            .to_canonical_cbor()
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let encoded = encode_request(&original_request, &request_bytes, &original_attempt, 7)?;
        let decoded = decode_request(&encoded.control, &encoded.attempt_stream)?;
        assert_eq!(decoded.provider_request_id, encoded.provider_request_id);
        assert_eq!(decoded.attempt_id, encoded.attempt_id);
        assert_eq!(decoded.slx1_digest, encoded.digest);
        assert_eq!(
            decoded.input_descriptor(),
            PayloadDescriptor {
                byte_length: encoded.attempt_stream.len() as u64,
                digest: domain_digest(INPUT_DOMAIN, &encoded.attempt_stream),
            }
        );
        assert_eq!(decoded.request, original_request);
        assert_eq!(decoded.attempt, original_attempt);

        let mut changed_stream = encoded.attempt_stream.clone();
        changed_stream[0] ^= 1;
        assert_eq!(
            decode_request(&encoded.control, &changed_stream),
            Err(AdapterError::ProtocolFailure)
        );
        let document = decode_canonical_with_limit(&encoded.control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let mut wrapper = array_values(&document)
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();
        wrapper[1] = Value::Bytes(vec![0; 32]);
        let wrong_digest = encode_with_limit(&Value::Array(wrapper), CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        assert_eq!(
            decode_request(&wrong_digest, &encoded.attempt_stream),
            Err(AdapterError::ProtocolFailure)
        );
        let fields = array_values(&document).map_err(|_| AdapterError::ProtocolFailure)?;
        let mut unsigned = array_values(&fields[0])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();
        unsigned[2] = Value::Bytes(vec![99; 16]);
        let (wrong_identity, _) = protocol_record("SLX1", unsigned, false)?;
        assert_eq!(
            decode_request(&wrong_identity, &encoded.attempt_stream),
            Err(AdapterError::ProtocolFailure)
        );
        for (index, invalid) in [(0, Value::Text("not-slx1".to_owned())), (1, integer(2))] {
            let mut unsigned = array_values(&fields[0])
                .map_err(|_| AdapterError::ProtocolFailure)?
                .to_vec();
            unsigned[index] = invalid;
            let (malformed, _) = protocol_record("SLX1", unsigned, false)?;
            assert_eq!(
                decode_request(&malformed, &encoded.attempt_stream),
                Err(AdapterError::ProtocolFailure)
            );
        }
        Ok(())
    }

    #[test]
    fn server_rejects_every_malformed_slx1_field_boundary() -> Result<(), AdapterError> {
        assert_eq!(
            decode_staged_request(
                &[],
                Cursor::new([]),
                SELECTOR_INPUT_LIMIT as u64 + 1,
                [0; 32],
            ),
            Err(AdapterError::ProtocolFailure)
        );
        let evaluation_request = canonical_request()?;
        let request_bytes = evaluation_request
            .to_canonical_cbor()
            .map_err(protocol_failure)?;
        let encoded = encode_request(&evaluation_request, &request_bytes, &attempt(), 7)?;
        let document = decode_canonical_with_limit(&encoded.control, CONTROL_LIMIT)
            .map_err(protocol_failure)?;
        let wrapper = array_values(&document).map_err(protocol_failure)?;
        let original = array_values(&wrapper[0]).map_err(protocol_failure)?;

        for (index, invalid) in [
            (0, integer(1)),
            (1, Value::Text("one".to_owned())),
            (2, Value::Bytes(vec![0; 15])),
            (3, Value::Bytes(vec![0; 15])),
            (4, integer(1)),
            (4, Value::Bytes(vec![0xff])),
            (5, Value::Array(vec![integer(1)])),
            (
                5,
                Value::Array(vec![
                    Value::Text("length".to_owned()),
                    Value::Bytes(vec![0; 32]),
                ]),
            ),
            (5, Value::Array(vec![integer(1), Value::Bytes(vec![0; 31])])),
        ] {
            let mut fields = original.to_vec();
            fields[index] = invalid;
            let (control, _) = protocol_record("SLX1", fields, false)?;
            assert_eq!(
                decode_request(&control, &encoded.attempt_stream),
                Err(AdapterError::ProtocolFailure)
            );
        }

        let mut wrong_digest_descriptor = original.to_vec();
        wrong_digest_descriptor[5] = Value::Array(vec![
            integer(encoded.attempt_stream.len() as u64),
            Value::Bytes(vec![99; 32]),
        ]);
        let (control, _) = protocol_record("SLX1", wrong_digest_descriptor, false)?;
        assert_eq!(
            decode_request(&control, &encoded.attempt_stream),
            Err(AdapterError::ProtocolFailure)
        );

        let malformed_controls = [
            vec![0xff],
            encode_with_limit(&Value::Array(vec![integer(1)]), CONTROL_LIMIT)
                .map_err(protocol_failure)?,
            encode_with_limit(
                &Value::Array(vec![
                    Value::Array(vec![integer(1)]),
                    Value::Bytes(vec![0; 32]),
                ]),
                CONTROL_LIMIT,
            )
            .map_err(protocol_failure)?,
            encode_with_limit(
                &Value::Array(vec![wrapper[0].clone(), Value::Bytes(vec![0; 31])]),
                CONTROL_LIMIT,
            )
            .map_err(protocol_failure)?,
        ];
        for control in malformed_controls {
            assert_eq!(
                decode_request(&control, &encoded.attempt_stream),
                Err(AdapterError::ProtocolFailure)
            );
        }
        let malformed_attempt = [0xff];
        let mut fields = original.to_vec();
        fields[5] = descriptor(
            &malformed_attempt,
            domain_digest(INPUT_DOMAIN, &malformed_attempt),
        );
        let (control, _) = protocol_record("SLX1", fields, false)?;
        assert_eq!(
            decode_request(&control, &malformed_attempt),
            Err(AdapterError::ProtocolFailure)
        );
        Ok(())
    }

    #[test]
    fn server_encoder_round_trips_authenticated_sly1() -> Result<(), AdapterError> {
        let evaluation_request = canonical_request()?;
        let request_bytes = evaluation_request
            .to_canonical_cbor()
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let client_request = encode_request(&evaluation_request, &request_bytes, &attempt(), 0)?;
        let server_request =
            decode_request(&client_request.control, &client_request.attempt_stream)?;
        let (control, trailing, _) =
            admitted_reply(&client_request, evaluation_request.request_digest, 0)?;
        let document = decode_canonical_with_limit(&control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&document).map_err(|_| AdapterError::ProtocolFailure)?;
        let fields = array_values(&wrapper[0]).map_err(|_| AdapterError::ProtocolFailure)?;
        let audit_records = array_values(&fields[10])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .iter()
            .map(|record| bytes(record).map(ToOwned::to_owned))
            .collect::<Result<Vec<_>, _>>()?;
        let reply = AuthenticatedSelectorReply {
            execute_request: bytes(&fields[5])?,
            terminal: SelectorProviderTerminal::Result {
                result: bytes(&fields[7])?,
                grant: Some(required_bytes(&fields[8])?),
                receipt: Some(required_bytes(&fields[9])?),
                audit_records: &audit_records,
                output: Some(&trailing),
                negative_probe: TEST_NEGATIVE_PROBE,
            },
        };
        // ADR-069 R9 §4.5: an SPR1 whose ordinal 21 is not the admitted
        // HCP1 ordinal 7 is refused on the root selector path.
        let forged = AuthenticatedSelectorReply {
            terminal: SelectorProviderTerminal::Result {
                result: bytes(&fields[7])?,
                grant: Some(required_bytes(&fields[8])?),
                receipt: Some(required_bytes(&fields[9])?),
                audit_records: &audit_records,
                output: Some(&trailing),
                negative_probe: [76; 32],
            },
            ..reply
        };
        assert_eq!(
            encode_authenticated_reply(&server_request, forged).map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );
        let encoded = encode_authenticated_reply(&server_request, reply)?;
        assert_eq!(encoded.trailing, trailing);
        assert_eq!(
            decode_reply(
                &encoded.control,
                &encoded.trailing,
                &client_request,
                evaluation_request.request_digest,
                1024
            )?
            .observation?,
            SubjectObservation {
                result: SubjectResult::Output(vec![77]),
                usage: ResourceUsage::default(),
            }
        );
        for (field, value) in [
            (5, Value::Bytes(vec![99; 32])),
            (6, Value::Bytes(vec![99; 32])),
            (8, Value::Bytes(vec![99; 32])),
            (9, Value::Bytes(vec![99; 32])),
            (
                19,
                Value::Array(vec![Value::Text("other-capability".to_owned())]),
            ),
        ] {
            let changed = rewrite_spx(fields, |spx| {
                spx[field] = value;
                Ok(())
            })?;
            let changed = decode_canonical_with_limit(&changed, CONTROL_LIMIT)
                .map_err(|_| AdapterError::ProtocolFailure)?;
            let changed_wrapper =
                array_values(&changed).map_err(|_| AdapterError::ProtocolFailure)?;
            let changed_fields =
                array_values(&changed_wrapper[0]).map_err(|_| AdapterError::ProtocolFailure)?;
            assert_eq!(
                encode_authenticated_reply(
                    &server_request,
                    AuthenticatedSelectorReply {
                        execute_request: bytes(&changed_fields[5])?,
                        ..reply
                    },
                )
                .map(|_| ()),
                Err(AdapterError::ProtocolFailure)
            );
        }
        Ok(())
    }

    #[test]
    fn server_encoder_binds_staged_output_descriptor() -> Result<(), AdapterError> {
        let evaluation_request = canonical_request()?;
        let request_bytes = evaluation_request
            .to_canonical_cbor()
            .map_err(protocol_failure)?;
        let client_request = encode_request(&evaluation_request, &request_bytes, &attempt(), 0)?;
        let server_request =
            decode_request(&client_request.control, &client_request.attempt_stream)?;
        let (control, trailing, _) =
            admitted_reply(&client_request, evaluation_request.request_digest, 0)?;
        let document =
            decode_canonical_with_limit(&control, CONTROL_LIMIT).map_err(protocol_failure)?;
        let wrapper = array_values(&document).map_err(protocol_failure)?;
        let fields = array_values(&wrapper[0]).map_err(protocol_failure)?;
        let audit_records = array_values(&fields[10])
            .map_err(protocol_failure)?
            .iter()
            .map(|record| bytes(record).map(ToOwned::to_owned))
            .collect::<Result<Vec<_>, _>>()?;
        let output = PayloadDescriptor {
            byte_length: trailing.len() as u64,
            digest: domain_digest(OUTPUT_DOMAIN, &trailing),
        };
        let reply = |descriptor| -> Result<_, AdapterError> {
            Ok(AuthenticatedSelectorReply {
                execute_request: bytes(&fields[5])?,
                terminal: SelectorProviderTerminal::StagedResult {
                    result: bytes(&fields[7])?,
                    grant: Some(required_bytes(&fields[8])?),
                    receipt: Some(required_bytes(&fields[9])?),
                    audit_records: &audit_records,
                    output: Some(descriptor),
                    negative_probe: TEST_NEGATIVE_PROBE,
                },
            })
        };
        assert!(
            encode_authenticated_reply(&server_request, reply(&output)?)?
                .trailing
                .is_empty()
        );
        let mismatched_output = PayloadDescriptor {
            byte_length: output.byte_length + 1,
            digest: output.digest,
        };
        assert_eq!(
            encode_authenticated_reply(&server_request, reply(&mismatched_output)?).map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );
        Ok(())
    }

    #[test]
    fn server_encoder_covers_pre_admission_results_and_rejects_mixed_evidence(
    ) -> Result<(), AdapterError> {
        let evaluation_request = canonical_request()?;
        let request_bytes = evaluation_request
            .to_canonical_cbor()
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let client_request = encode_request(&evaluation_request, &request_bytes, &attempt(), 0)?;
        let server_request =
            decode_request(&client_request.control, &client_request.attempt_stream)?;

        for outcome in [2, 3] {
            let control =
                unavailable_reply(&client_request, evaluation_request.request_digest, outcome)?;
            let document = decode_canonical_with_limit(&control, CONTROL_LIMIT)
                .map_err(|_| AdapterError::ProtocolFailure)?;
            let wrapper = array_values(&document).map_err(|_| AdapterError::ProtocolFailure)?;
            let fields = array_values(&wrapper[0]).map_err(|_| AdapterError::ProtocolFailure)?;
            let reply = AuthenticatedSelectorReply {
                execute_request: bytes(&fields[5])?,
                terminal: SelectorProviderTerminal::Result {
                    result: bytes(&fields[7])?,
                    grant: None,
                    receipt: None,
                    audit_records: &[],
                    output: None,
                    negative_probe: TEST_NEGATIVE_PROBE,
                },
            };
            assert!(encode_authenticated_reply(&server_request, reply).is_ok());

            let mixed = AuthenticatedSelectorReply {
                execute_request: bytes(&fields[5])?,
                terminal: SelectorProviderTerminal::Result {
                    result: bytes(&fields[7])?,
                    grant: Some(b"unexpected"),
                    receipt: None,
                    audit_records: &[],
                    output: None,
                    negative_probe: TEST_NEGATIVE_PROBE,
                },
            };
            assert_eq!(
                encode_authenticated_reply(&server_request, mixed).map(|_| ()),
                Err(AdapterError::ProtocolFailure)
            );
        }
        Ok(())
    }

    #[test]
    fn server_encoder_rejects_malformed_terminal_material_at_each_boundary(
    ) -> Result<(), AdapterError> {
        let evaluation_request = canonical_request()?;
        let request_bytes = evaluation_request
            .to_canonical_cbor()
            .map_err(protocol_failure)?;
        let client_request = encode_request(&evaluation_request, &request_bytes, &attempt(), 0)?;
        let server_request =
            decode_request(&client_request.control, &client_request.attempt_stream)?;

        let malformed_execute = AuthenticatedSelectorReply {
            execute_request: b"not cbor",
            terminal: SelectorProviderTerminal::Error { error: b"not cbor" },
        };
        assert_eq!(
            encode_authenticated_reply(&server_request, malformed_execute).map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );

        let (control, trailing, _) =
            admitted_reply(&client_request, evaluation_request.request_digest, 0)?;
        let evidence = admitted_evidence(&control)?;
        let execute = bytes(&evidence.fields[5])?;
        let result = bytes(&evidence.fields[7])?;
        let grant = required_bytes(&evidence.fields[8])?;
        let receipt = required_bytes(&evidence.fields[9])?;
        let audit_records = array_values(&evidence.fields[10])
            .map_err(protocol_failure)?
            .iter()
            .map(|record| bytes(record).map(ToOwned::to_owned))
            .collect::<Result<Vec<_>, _>>()?;
        let (foreign_control, _, _) = admitted_reply(&client_request, [99; 32], 0)?;
        let foreign_evidence = admitted_evidence(&foreign_control)?;
        let foreign_grant = required_bytes(&foreign_evidence.fields[8])?;

        for (candidate_result, candidate_grant, candidate_receipt) in [
            (b"not cbor".as_slice(), Some(grant), Some(receipt)),
            (result, None, Some(receipt)),
            (result, Some(grant), None),
            (result, Some(b"not cbor".as_slice()), Some(receipt)),
            (result, Some(grant), Some(b"not cbor".as_slice())),
            (result, Some(foreign_grant), Some(receipt)),
        ] {
            let reply = AuthenticatedSelectorReply {
                execute_request: execute,
                terminal: SelectorProviderTerminal::Result {
                    result: candidate_result,
                    grant: candidate_grant,
                    receipt: candidate_receipt,
                    audit_records: &audit_records,
                    output: Some(&trailing),
                    negative_probe: TEST_NEGATIVE_PROBE,
                },
            };
            assert_eq!(
                encode_authenticated_reply(&server_request, reply).map(|_| ()),
                Err(AdapterError::ProtocolFailure)
            );
        }

        let oversized_error = SandboxLocalError {
            phase: SandboxLocalErrorPhase::BeforeSpx1,
            operation: Some(SandboxProviderOperation::Execute),
            request_id: Some(server_request.provider_request_id),
            attempt_id: Some(server_request.attempt_id),
            agr1_digest: None,
            code: SandboxLocalErrorCode::PolicyUnavailable,
            safe_detail: Some("x".repeat(257)),
        };
        assert_eq!(
            encode_local_error_reply(&oversized_error).map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );
        let mut control_oversized_error = oversized_error;
        control_oversized_error.safe_detail = Some("x".repeat(CONTROL_LIMIT));
        assert_eq!(
            encode_local_error_reply(&control_oversized_error).map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );

        let unavailable = unavailable_reply(&client_request, evaluation_request.request_digest, 2)?;
        let unavailable_document =
            decode_canonical_with_limit(&unavailable, CONTROL_LIMIT).map_err(protocol_failure)?;
        let unavailable_wrapper = array_values(&unavailable_document).map_err(protocol_failure)?;
        let unavailable_fields = array_values(&unavailable_wrapper[0]).map_err(protocol_failure)?;
        let unavailable_result =
            SandboxProviderResult::from_canonical_cbor(bytes(&unavailable_fields[7])?)
                .map_err(protocol_failure)?;
        assert_eq!(
            encode_admitted_result(
                bytes(&unavailable_fields[5])?,
                bytes(&unavailable_fields[7])?,
                &unavailable_result,
                None,
                None,
                &[],
                None,
                TEST_NEGATIVE_PROBE,
            )
            .map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );
        Ok(())
    }

    #[test]
    fn server_encoder_covers_admitted_non_output_results() -> Result<(), AdapterError> {
        let evaluation_request = canonical_request()?;
        let request_bytes = evaluation_request
            .to_canonical_cbor()
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let client_request = encode_request(&evaluation_request, &request_bytes, &attempt(), 0)?;
        let server_request =
            decode_request(&client_request.control, &client_request.attempt_stream)?;
        for outcome in [1, 4] {
            let (control, trailing, _) =
                admitted_reply(&client_request, evaluation_request.request_digest, outcome)?;
            let evidence = admitted_evidence(&control)?;
            let audit_records = array_values(&evidence.fields[10])
                .map_err(|_| AdapterError::ProtocolFailure)?
                .iter()
                .map(|record| bytes(record).map(ToOwned::to_owned))
                .collect::<Result<Vec<_>, _>>()?;
            let encoded = encode_authenticated_reply(
                &server_request,
                AuthenticatedSelectorReply {
                    execute_request: bytes(&evidence.fields[5])?,
                    terminal: SelectorProviderTerminal::Result {
                        result: bytes(&evidence.fields[7])?,
                        grant: Some(required_bytes(&evidence.fields[8])?),
                        receipt: Some(required_bytes(&evidence.fields[9])?),
                        audit_records: &audit_records,
                        output: None,
                        negative_probe: TEST_NEGATIVE_PROBE,
                    },
                },
            )?;
            assert!(encoded.trailing.is_empty());
            assert!(trailing.is_empty());
            assert_eq!(
                encode_authenticated_reply(
                    &server_request,
                    AuthenticatedSelectorReply {
                        execute_request: bytes(&evidence.fields[5])?,
                        terminal: SelectorProviderTerminal::Result {
                            result: bytes(&evidence.fields[7])?,
                            grant: Some(required_bytes(&evidence.fields[8])?),
                            receipt: Some(required_bytes(&evidence.fields[9])?),
                            audit_records: &audit_records,
                            output: Some(b"unexpected"),
                            negative_probe: TEST_NEGATIVE_PROBE,
                        },
                    },
                )
                .map(|_| ()),
                Err(AdapterError::ProtocolFailure)
            );
        }

        let (completed, _, _) =
            admitted_reply(&client_request, evaluation_request.request_digest, 0)?;
        let completed = admitted_evidence(&completed)?;
        let completed_audit = array_values(&completed.fields[10])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .iter()
            .map(|record| bytes(record).map(ToOwned::to_owned))
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(
            encode_authenticated_reply(
                &server_request,
                AuthenticatedSelectorReply {
                    execute_request: bytes(&completed.fields[5])?,
                    terminal: SelectorProviderTerminal::Result {
                        result: bytes(&completed.fields[7])?,
                        grant: Some(required_bytes(&completed.fields[8])?),
                        receipt: Some(required_bytes(&completed.fields[9])?),
                        audit_records: &completed_audit,
                        output: Some(b"wrong output"),
                        negative_probe: TEST_NEGATIVE_PROBE,
                    },
                },
            )
            .map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );
        Ok(())
    }

    #[test]
    fn server_encoder_covers_signed_provider_error() -> Result<(), AdapterError> {
        let evaluation_request = canonical_request()?;
        let request_bytes = evaluation_request
            .to_canonical_cbor()
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let client_request = encode_request(&evaluation_request, &request_bytes, &attempt(), 0)?;
        let server_request =
            decode_request(&client_request.control, &client_request.attempt_stream)?;
        let (error, _) = protocol_record(
            "SPE1",
            vec![
                Value::Text("SPE1".to_owned()),
                integer(1),
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
                integer(0),
                Value::Null,
                Value::Text("runtime-key".to_owned()),
            ],
            true,
        )?;
        let execute = execute_request(&client_request, evaluation_request.request_digest)?;
        let encoded = encode_authenticated_reply(
            &server_request,
            AuthenticatedSelectorReply {
                execute_request: &execute,
                terminal: SelectorProviderTerminal::Error { error: &error },
            },
        )?;
        assert!(encoded.trailing.is_empty());
        Ok(())
    }

    #[test]
    fn server_encoder_emits_only_canonical_empty_local_replies() -> Result<(), AdapterError> {
        let request = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let errors = [
            SandboxLocalError {
                phase: SandboxLocalErrorPhase::BeforeSpx1,
                operation: Some(SandboxProviderOperation::Execute),
                request_id: Some(request.provider_request_id),
                attempt_id: Some(request.attempt_id),
                agr1_digest: None,
                code: SandboxLocalErrorCode::PolicyUnavailable,
                safe_detail: None,
            },
            SandboxLocalError {
                phase: SandboxLocalErrorPhase::AfterSpx1BeforeAdmission,
                operation: Some(SandboxProviderOperation::Execute),
                request_id: Some(request.provider_request_id),
                attempt_id: Some(request.attempt_id),
                agr1_digest: None,
                code: SandboxLocalErrorCode::ProviderUnavailable,
                safe_detail: Some("provider unavailable".to_owned()),
            },
            SandboxLocalError {
                phase: SandboxLocalErrorPhase::AfterAdmission,
                operation: Some(SandboxProviderOperation::Execute),
                request_id: Some(request.provider_request_id),
                attempt_id: Some(request.attempt_id),
                agr1_digest: Some([9; 32]),
                code: SandboxLocalErrorCode::ProviderTerminalUnavailable,
                safe_detail: Some("terminal unavailable".to_owned()),
            },
        ];
        for error in &errors {
            let encoded = encode_local_error_reply(error)?;
            assert!(encoded.trailing.is_empty());
            assert_eq!(
                SandboxLocalError::from_canonical_cbor(&encoded.control)
                    .map_err(|_| AdapterError::ProtocolFailure)?,
                *error
            );
        }
        Ok(())
    }

    #[test]
    fn slx1_rejects_invalid_attempts_and_oversized_control() -> Result<(), AdapterError> {
        let mut invalid = attempt();
        invalid.case_id.clear();
        assert_eq!(
            encode_request(&request(), b"evr1", &invalid, 0).map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );
        let oversized = vec![0; CONTROL_LIMIT + 1];
        assert_eq!(
            encode_request(&request(), &oversized, &attempt(), 0).map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );
        let empty = encode_request(&request(), &[], &attempt(), 0)?;
        let value = decode_canonical_with_limit(&empty.control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array(&value, 2).map_err(|_| AdapterError::ProtocolFailure)?;
        let unsigned = encode_with_limit(&wrapper[0], CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let payload_length = CONTROL_LIMIT
            .checked_sub(unsigned.len() + 4)
            .ok_or(AdapterError::ProtocolFailure)?;
        let wrapper_overflow = vec![0; payload_length];
        assert_eq!(
            encode_request(&request(), &wrapper_overflow, &attempt(), 0).map(|_| ()),
            Err(AdapterError::ProtocolFailure)
        );
        Ok(())
    }

    fn local_error(phase: u64, request: &EncodedSelectorRequest) -> Result<Vec<u8>, AdapterError> {
        local_error_with_fields(vec![
            Value::Text("SLE1".to_owned()),
            integer(1),
            integer(phase),
            integer(1),
            Value::Bytes(request.provider_request_id.to_vec()),
            Value::Bytes(request.attempt_id.to_vec()),
            if phase == 2 {
                Value::Bytes(vec![3; 32])
            } else {
                Value::Null
            },
            integer(if phase == 2 { 7 } else { 2 }),
            Value::Null,
        ])
    }

    fn local_error_with_fields(fields: Vec<Value>) -> Result<Vec<u8>, AdapterError> {
        encode_with_limit(&Value::Array(fields), CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)
    }

    fn optional_digest(value: Option<[u8; 32]>) -> Value {
        value.map_or(Value::Null, |digest| Value::Bytes(digest.to_vec()))
    }

    fn protocol_record(
        magic: &str,
        fields: Vec<Value>,
        signed: bool,
    ) -> Result<(Vec<u8>, [u8; 32]), AdapterError> {
        let unsigned = Value::Array(fields);
        let unsigned_bytes = encode_with_limit(&unsigned, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let mut domain = format!("PiglorOS.{magic}.v1").into_bytes();
        domain.push(0);
        let digest = domain_digest(&domain, &unsigned_bytes);
        let mut wrapper = vec![unsigned, Value::Bytes(digest.to_vec())];
        if signed {
            wrapper.push(Value::Bytes(vec![1; 64]));
        }
        let bytes = encode_with_limit(&Value::Array(wrapper), CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        Ok((bytes, digest))
    }

    fn execute_request(
        request: &EncodedSelectorRequest,
        evr1_digest: [u8; 32],
    ) -> Result<Vec<u8>, AdapterError> {
        let mut fields = vec![
            Value::Text("SPX1".to_owned()),
            integer(1),
            Value::Array(vec![
                Value::Bytes(request.provider_request_id.to_vec()),
                Value::Bytes(vec![12; 32]),
                integer(1),
                Value::Bytes(vec![13; 16]),
            ]),
            Value::Bytes(request.attempt_id.to_vec()),
        ];
        for digest in 20_u8..35 {
            fields.push(Value::Bytes(vec![digest; 32]));
        }
        fields[5] = Value::Bytes(vec![2; 32]);
        fields[6] = Value::Bytes(vec![3; 32]);
        fields[8] = Value::Bytes(vec![15; 32]);
        fields[9] = Value::Bytes(vec![9; 32]);
        fields[12] = Value::Bytes(vec![12; 32]);
        fields.extend([
            Value::Array(vec![Value::Text("execute".to_owned())]),
            descriptor(
                &request.attempt_stream,
                domain_digest(INPUT_DOMAIN, &request.attempt_stream),
            ),
            Value::Array(Vec::new()),
        ]);
        fields[4] = Value::Bytes(evr1_digest.to_vec());
        protocol_record("SPX1", fields, false).map(|(bytes, _)| bytes)
    }

    fn audit_record(
        request: &EncodedSelectorRequest,
        sequence: u64,
        event: u8,
        authority: Vec<[u8; 32]>,
        previous: Option<[u8; 32]>,
    ) -> Result<(Vec<u8>, [u8; 32]), AdapterError> {
        protocol_record(
            "SAU1",
            vec![
                Value::Text("SAU1".to_owned()),
                integer(1),
                Value::Bytes(request.attempt_id.to_vec()),
                integer(sequence),
                integer(u64::from(event)),
                Value::Array(
                    authority
                        .into_iter()
                        .map(|digest| Value::Bytes(digest.to_vec()))
                        .collect(),
                ),
                optional_digest(previous),
                Value::Text("runtime-key".to_owned()),
            ],
            true,
        )
    }

    type AdmittedReply = (Vec<u8>, Vec<u8>, [u8; 32]);

    fn admission_grant(
        request: &EncodedSelectorRequest,
        evr1_digest: [u8; 32],
    ) -> Result<(Vec<u8>, [u8; 32]), AdapterError> {
        let mut fields = vec![
            Value::Text("AGR1".to_owned()),
            integer(1),
            Value::Bytes(request.provider_request_id.to_vec()),
            Value::Bytes(request.attempt_id.to_vec()),
        ];
        for digest in 40_u8..53 {
            fields.push(Value::Bytes(vec![digest; 32]));
        }
        fields.extend([
            integer(1),
            integer(2),
            integer(3),
            Value::Bytes(vec![53; 32]),
            Value::Bytes(vec![54; 32]),
            Value::Array(Vec::new()),
            Value::Bytes(vec![55; 32]),
            Value::Bytes(vec![56; 32]),
            Value::Text("runtime-key".to_owned()),
        ]);
        fields[4] = Value::Bytes(evr1_digest.to_vec());
        fields[5] = Value::Bytes(vec![23; 32]);
        fields[6] = Value::Bytes(vec![15; 32]);
        fields[7] = Value::Bytes(vec![9; 32]);
        fields[8] = Value::Bytes(vec![26; 32]);
        fields[9] = Value::Bytes(vec![27; 32]);
        fields[10] = Value::Bytes(vec![12; 32]);
        fields[11] = Value::Bytes(vec![29; 32]);
        fields[12] = Value::Bytes(vec![30; 32]);
        fields[13] = Value::Bytes(vec![31; 32]);
        fields[14] = Value::Bytes(vec![32; 32]);
        fields[15] = Value::Bytes(vec![33; 32]);
        fields[16] = Value::Bytes(vec![34; 32]);
        fields[21] = Value::Bytes(domain_digest(INPUT_DOMAIN, &request.attempt_stream).to_vec());
        fields[23] = Value::Bytes(vec![26; 32]);
        protocol_record("AGR1", fields, true)
    }

    fn audit_chain(
        request: &EncodedSelectorRequest,
        grant_digest: [u8; 32],
        events: &[u8],
        ready: Option<[u8; 32]>,
        release: Option<[u8; 32]>,
    ) -> Result<(Vec<Vec<u8>>, [u8; 32]), AdapterError> {
        let mut records = Vec::new();
        let mut previous = None;
        for (sequence, event) in events.iter().copied().enumerate() {
            let authority = match event {
                11 => vec![
                    grant_digest,
                    ready.ok_or(AdapterError::ProtocolFailure)?,
                    [63; 32],
                ],
                12 => vec![
                    grant_digest,
                    ready.ok_or(AdapterError::ProtocolFailure)?,
                    release.ok_or(AdapterError::ProtocolFailure)?,
                    [63; 32],
                ],
                _ => vec![grant_digest, [53; 32], [65; 32]],
            };
            let (bytes, digest) = audit_record(
                request,
                u64::try_from(sequence).map_err(|_| AdapterError::ProtocolFailure)?,
                event,
                authority,
                previous,
            )?;
            records.push(bytes);
            previous = Some(digest);
        }
        Ok((records, previous.ok_or(AdapterError::ProtocolFailure)?))
    }

    fn provider_receipt(
        request: &EncodedSelectorRequest,
        grant_digest: [u8; 32],
        sau1_digest: [u8; 32],
        ready: Option<[u8; 32]>,
        release: Option<[u8; 32]>,
    ) -> Result<(Vec<u8>, [u8; 32]), AdapterError> {
        protocol_record(
            "SPR1",
            vec![
                Value::Text("SPR1".to_owned()),
                integer(1),
                Value::Bytes(request.attempt_id.to_vec()),
                Value::Bytes(grant_digest.to_vec()),
                Value::Bytes(vec![31; 32]),
                Value::Bytes(vec![66; 32]),
                Value::Bytes(vec![26; 32]),
                Value::Bytes(vec![27; 32]),
                Value::Bytes(vec![12; 32]),
                Value::Bytes(vec![29; 32]),
                Value::Bytes(vec![30; 32]),
                integer(1),
                integer(2),
                integer(3),
                Value::Bytes(vec![34; 32]),
                Value::Bytes(vec![53; 32]),
                Value::Array(Vec::new()),
                optional_digest(ready),
                optional_digest(release),
                Value::Bytes(vec![74; 32]),
                Value::Bytes(vec![63; 32]),
                Value::Bytes(vec![75; 32]),
                Value::Bytes(vec![65; 32]),
                Value::Bytes(sau1_digest.to_vec()),
                Value::Text("runtime-key".to_owned()),
            ],
            true,
        )
    }

    fn provider_result(
        request: &EncodedSelectorRequest,
        outcome: u64,
        grant_digest: [u8; 32],
        receipt_digest: [u8; 32],
        events: &[u8],
        output: Option<(u64, [u8; 32])>,
    ) -> Result<Vec<u8>, AdapterError> {
        protocol_record(
            "SPY1",
            vec![
                Value::Text("SPY1".to_owned()),
                integer(1),
                Value::Bytes(request.provider_request_id.to_vec()),
                Value::Bytes(request.attempt_id.to_vec()),
                integer(outcome),
                output.as_ref().map_or(Value::Null, |(length, digest)| {
                    Value::Array(vec![integer(*length), Value::Bytes(digest.to_vec())])
                }),
                Value::Bytes(grant_digest.to_vec()),
                Value::Bytes(receipt_digest.to_vec()),
                Value::Array(
                    events
                        .iter()
                        .copied()
                        .map(|event| integer(u64::from(event)))
                        .collect(),
                ),
                Value::Text("runtime-key".to_owned()),
            ],
            true,
        )
        .map(|(bytes, _)| bytes)
    }

    fn admitted_reply(
        request: &EncodedSelectorRequest,
        evr1_digest: [u8; 32],
        outcome: u64,
    ) -> Result<AdmittedReply, AdapterError> {
        let (grant, grant_digest) = admission_grant(request, evr1_digest)?;
        let (events, ready, release) = match outcome {
            0 => (vec![11, 12], Some([61; 32]), Some([62; 32])),
            1 => (vec![1], None, None),
            4 => (vec![0], None, None),
            _ => return Err(AdapterError::ProtocolFailure),
        };
        let (audit_bytes, sau1_digest) =
            audit_chain(request, grant_digest, &events, ready, release)?;
        let (receipt, receipt_digest) =
            provider_receipt(request, grant_digest, sau1_digest, ready, release)?;
        let mut trailing = Vec::new();
        let output = if outcome == 0 {
            let observation = SubjectObservation {
                result: SubjectResult::Output(vec![77]),
                usage: ResourceUsage::default(),
            };
            write_observation(&mut trailing, &observation)
                .map_err(|_| AdapterError::ProtocolFailure)?;
            Some((
                u64::try_from(trailing.len()).map_err(|_| AdapterError::ProtocolFailure)?,
                domain_digest(OUTPUT_DOMAIN, &trailing),
            ))
        } else {
            None
        };
        let result = provider_result(
            request,
            outcome,
            grant_digest,
            receipt_digest,
            &events,
            output,
        )?;
        let fields = vec![
            Value::Text("SLY1".to_owned()),
            integer(1),
            Value::Bytes(request.provider_request_id.to_vec()),
            Value::Bytes(request.attempt_id.to_vec()),
            Value::Bytes(request.digest.to_vec()),
            Value::Bytes(execute_request(request, evr1_digest)?),
            integer(0),
            Value::Bytes(result),
            Value::Bytes(grant),
            Value::Bytes(receipt),
            Value::Array(audit_bytes.into_iter().map(Value::Bytes).collect()),
            output.map_or(Value::Null, |(length, digest)| {
                Value::Array(vec![integer(length), Value::Bytes(digest.to_vec())])
            }),
        ];
        let (control, _) = protocol_record("SLY1", fields, false)?;
        Ok((control, trailing, receipt_digest))
    }

    fn unavailable_reply(
        request: &EncodedSelectorRequest,
        evr1_digest: [u8; 32],
        outcome: u64,
    ) -> Result<Vec<u8>, AdapterError> {
        let (result, _) = protocol_record(
            "SPY1",
            vec![
                Value::Text("SPY1".to_owned()),
                integer(1),
                Value::Bytes(request.provider_request_id.to_vec()),
                Value::Bytes(request.attempt_id.to_vec()),
                integer(outcome),
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Array(Vec::new()),
                Value::Text("runtime-key".to_owned()),
            ],
            true,
        )?;
        protocol_record(
            "SLY1",
            vec![
                Value::Text("SLY1".to_owned()),
                integer(1),
                Value::Bytes(request.provider_request_id.to_vec()),
                Value::Bytes(request.attempt_id.to_vec()),
                Value::Bytes(request.digest.to_vec()),
                Value::Bytes(execute_request(request, evr1_digest)?),
                integer(0),
                Value::Bytes(result),
                Value::Null,
                Value::Null,
                Value::Array(Vec::new()),
                Value::Null,
            ],
            false,
        )
        .map(|(bytes, _)| bytes)
    }

    struct AdmittedEvidence {
        fields: Vec<Value>,
        result: SandboxProviderResult,
        grant: AdmissionGrant,
        receipt: SandboxProviderReceipt,
    }

    fn admitted_evidence(control: &[u8]) -> Result<AdmittedEvidence, AdapterError> {
        let document = decode_canonical_with_limit(control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&document).map_err(|_| AdapterError::ProtocolFailure)?;
        let fields = array_values(&wrapper[0])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();
        Ok(AdmittedEvidence {
            result: SandboxProviderResult::from_canonical_cbor(bytes(&fields[7])?)
                .map_err(|_| AdapterError::ProtocolFailure)?,
            grant: AdmissionGrant::from_canonical_cbor(required_bytes(&fields[8])?)
                .map_err(|_| AdapterError::ProtocolFailure)?,
            receipt: SandboxProviderReceipt::from_canonical_cbor(required_bytes(&fields[9])?)
                .map_err(|_| AdapterError::ProtocolFailure)?,
            fields,
        })
    }

    #[test]
    fn pre_admission_result_errors_remain_unauthenticated_protocol_failures(
    ) -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let control = unavailable_reply(&encoded, [14; 32], 2)?;
        let document = decode_canonical_with_limit(&control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&document).map_err(|_| AdapterError::ProtocolFailure)?;
        let mut fields = array_values(&wrapper[0])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();
        fields[11] = Value::Array(Vec::new());
        assert_eq!(
            decode_provider_result(&fields, &[], &encoded, 1),
            Err(AdapterError::ProtocolFailure)
        );
        Ok(())
    }

    fn rewrite_spx(
        fields: &[Value],
        mutate: impl FnOnce(&mut Vec<Value>) -> Result<(), AdapterError>,
    ) -> Result<Vec<u8>, AdapterError> {
        let spx = decode_canonical_with_limit(bytes(&fields[5])?, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&spx).map_err(|_| AdapterError::ProtocolFailure)?;
        let mut unsigned = array_values(&wrapper[0])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();
        mutate(&mut unsigned)?;
        let (spx, _) = protocol_record("SPX1", unsigned, false)?;
        let mut changed = fields.to_vec();
        changed[5] = Value::Bytes(spx);
        protocol_record("SLY1", changed, false).map(|(control, _)| control)
    }

    fn rewrite_provider_result(
        fields: &[Value],
        mutate: impl FnOnce(&mut Vec<Value>),
    ) -> Result<Vec<Value>, AdapterError> {
        let result = decode_canonical_with_limit(bytes(&fields[7])?, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&result).map_err(|_| AdapterError::ProtocolFailure)?;
        let mut unsigned = array_values(&wrapper[0])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();
        mutate(&mut unsigned);
        let (result, _) = protocol_record("SPY1", unsigned, true)?;
        let mut changed = fields.to_vec();
        changed[7] = Value::Bytes(result);
        Ok(changed)
    }

    fn rewrite_audit(
        fields: &[Value],
        index: usize,
        mutate: impl FnOnce(&mut Vec<Value>),
    ) -> Result<Vec<Value>, AdapterError> {
        let mut changed = fields.to_vec();
        let Value::Array(records) = &mut changed[10] else {
            return Err(AdapterError::ProtocolFailure);
        };
        let record = decode_canonical_with_limit(bytes(&records[index])?, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&record).map_err(|_| AdapterError::ProtocolFailure)?;
        let mut unsigned = array_values(&wrapper[0])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();
        mutate(&mut unsigned);
        let (record, _) = protocol_record("SAU1", unsigned, true)?;
        records[index] = Value::Bytes(record);
        Ok(changed)
    }

    #[test]
    fn sle1_preserves_pre_and_post_admission_failure_classes() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let pre = decode_reply(&local_error(0, &encoded)?, &[], &encoded, [14; 32], 1024)?;
        assert_eq!(pre.observation, Err(AdapterError::Unavailable));
        let post = decode_reply(&local_error(2, &encoded)?, &[], &encoded, [14; 32], 1024)?;
        assert_eq!(
            post.observation,
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        assert_eq!(
            decode_reply(&local_error(0, &encoded)?, &[1], &encoded, [14; 32], 1024,),
            Err(AdapterError::ProtocolFailure)
        );
        assert_eq!(
            decode_reply(b"not-cbor", &[], &encoded, [14; 32], 1024),
            Err(AdapterError::ProtocolFailure)
        );
        Ok(())
    }

    #[test]
    fn admission_evidence_marker_rejects_incomplete_sly1_frames() -> Result<(), AdapterError> {
        assert!(!reply_carries_admission_evidence(b"not-cbor"));
        for value in [
            Value::Null,
            Value::Array(vec![Value::Null, Value::Null]),
            Value::Array(vec![Value::Array(vec![Value::Null; 11]), Value::Null]),
        ] {
            let bytes = encode_with_limit(&value, CONTROL_LIMIT)
                .map_err(|_| AdapterError::ProtocolFailure)?;
            assert!(!reply_carries_admission_evidence(&bytes));
        }
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let unavailable = unavailable_reply(&encoded, [14; 32], 2)?;
        assert!(!reply_carries_admission_evidence(&unavailable));
        let (control, _, _) = admitted_reply(&encoded, [14; 32], 0)?;
        assert!(reply_carries_admission_evidence(&control));
        Ok(())
    }

    #[test]
    fn sle1_accepts_every_phase_operation_and_failure_code() -> Result<(), AdapterError> {
        use crate::sandbox_provider_protocol::{
            SandboxLocalErrorCode, SandboxLocalErrorPhase, SandboxProviderOperation,
        };

        let valid_cases = [
            (0, Some(1), Some([1; 16]), Some([2; 16]), None, 2),
            (0, None, None, None, None, 6),
            (0, None, None, None, None, 4),
            (0, Some(1), Some([1; 16]), Some([2; 16]), None, 5),
            (0, Some(1), Some([1; 16]), Some([2; 16]), None, 6),
            (1, Some(1), Some([1; 16]), Some([2; 16]), None, 0),
            (1, Some(1), Some([1; 16]), Some([2; 16]), None, 1),
            (1, Some(1), Some([1; 16]), Some([2; 16]), None, 3),
            (1, Some(1), Some([1; 16]), Some([2; 16]), None, 8),
            (2, Some(1), Some([1; 16]), Some([2; 16]), Some([3; 32]), 3),
            (2, Some(1), Some([1; 16]), Some([2; 16]), Some([3; 32]), 7),
            (2, Some(1), Some([1; 16]), Some([2; 16]), Some([3; 32]), 8),
        ];
        for (phase, operation, request_id, attempt_id, grant, code) in valid_cases {
            let bytes = local_error_with_fields(vec![
                Value::Text("SLE1".to_owned()),
                integer(1),
                integer(phase),
                operation.map_or(Value::Null, integer),
                request_id.map_or(Value::Null, |id| Value::Bytes(id.to_vec())),
                attempt_id.map_or(Value::Null, |id| Value::Bytes(id.to_vec())),
                grant.map_or(Value::Null, |digest| Value::Bytes(digest.to_vec())),
                integer(code),
                Value::Null,
            ])?;
            SandboxLocalError::from_canonical_cbor(&bytes)
                .map_err(|_| AdapterError::ProtocolFailure)?;
        }

        for (code, expected) in [
            (0, SandboxProviderOperation::Describe),
            (1, SandboxProviderOperation::Execute),
            (2, SandboxProviderOperation::Cancel),
            (3, SandboxProviderOperation::Reconcile),
        ] {
            let bytes = local_error_with_fields(vec![
                Value::Text("SLE1".to_owned()),
                integer(1),
                integer(0),
                integer(code),
                Value::Bytes(vec![1; 16]),
                Value::Bytes(vec![2; 16]),
                Value::Null,
                integer(2),
                Value::Null,
            ])?;
            if expected == SandboxProviderOperation::Execute {
                let decoded = SandboxLocalError::from_canonical_cbor(&bytes)
                    .map_err(|_| AdapterError::ProtocolFailure)?;
                assert_eq!(decoded.operation, Some(expected));
                assert_eq!(decoded.phase, SandboxLocalErrorPhase::BeforeSpx1);
                assert_eq!(decoded.code, SandboxLocalErrorCode::PolicyUnavailable);
            } else {
                assert!(SandboxLocalError::from_canonical_cbor(&bytes).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn sle1_rejects_zero_and_inconsistent_phase_bindings() -> Result<(), AdapterError> {
        let invalid_cases = [
            (0, None, None, None, None, 0),
            (0, Some(1), Some([0; 16]), Some([2; 16]), None, 5),
            (0, Some(1), Some([1; 16]), Some([0; 16]), None, 5),
            (0, Some(1), Some([1; 16]), Some([2; 16]), Some([0; 32]), 5),
            (0, Some(0), Some([1; 16]), Some([2; 16]), None, 5),
            (0, Some(0), None, None, None, 4),
            (0, Some(1), Some([1; 16]), None, None, 5),
            (0, Some(1), Some([1; 16]), Some([2; 16]), Some([3; 32]), 5),
            (1, None, Some([1; 16]), Some([2; 16]), None, 0),
            (1, Some(1), None, Some([2; 16]), None, 0),
            (1, Some(1), Some([1; 16]), None, None, 0),
            (1, Some(1), Some([1; 16]), Some([2; 16]), Some([3; 32]), 0),
            (1, Some(1), Some([1; 16]), Some([2; 16]), None, 7),
            (2, None, Some([1; 16]), Some([2; 16]), Some([3; 32]), 7),
            (2, Some(1), None, Some([2; 16]), Some([3; 32]), 7),
            (2, Some(1), Some([1; 16]), None, Some([3; 32]), 7),
            (2, Some(1), Some([1; 16]), Some([2; 16]), None, 7),
            (2, Some(1), Some([1; 16]), Some([2; 16]), Some([3; 32]), 0),
        ];
        for (phase, operation, request_id, attempt_id, grant, code) in invalid_cases {
            let bytes = local_error_with_fields(vec![
                Value::Text("SLE1".to_owned()),
                integer(1),
                integer(phase),
                operation.map_or(Value::Null, integer),
                request_id.map_or(Value::Null, |id| Value::Bytes(id.to_vec())),
                attempt_id.map_or(Value::Null, |id| Value::Bytes(id.to_vec())),
                grant.map_or(Value::Null, |digest| Value::Bytes(digest.to_vec())),
                integer(code),
                Value::Null,
            ])?;
            assert!(SandboxLocalError::from_canonical_cbor(&bytes).is_err());
        }
        Ok(())
    }

    #[test]
    fn sly1_maps_every_terminal_class_and_preserves_completed_output() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        for outcome in [0, 1, 4] {
            let (control, trailing, receipt_digest) = admitted_reply(&encoded, [14; 32], outcome)?;
            let reply = decode_reply(&control, &trailing, &encoded, [14; 32], 1024)?;
            assert_eq!(reply.provenance, Some(receipt_digest));
            if outcome == 0 {
                assert_eq!(
                    reply.observation?,
                    SubjectObservation {
                        result: SubjectResult::Output(vec![77]),
                        usage: ResourceUsage::default(),
                    }
                );
            } else {
                assert_eq!(
                    reply.observation?,
                    SubjectObservation {
                        result: SubjectResult::Unavailable,
                        usage: ResourceUsage::default(),
                    }
                );
            }
        }
        for outcome in [2, 3] {
            let control = unavailable_reply(&encoded, [14; 32], outcome)?;
            let reply = decode_reply(&control, &[], &encoded, [14; 32], 1024)?;
            assert_eq!(
                reply,
                DecodedSelectorReply {
                    observation: Ok(SubjectObservation {
                        result: SubjectResult::Unavailable,
                        usage: ResourceUsage::default(),
                    }),
                    provenance: None,
                }
            );
        }
        Ok(())
    }

    #[test]
    fn admitted_completed_reply_aborts_on_signed_malformed_output() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, _, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let evidence = admitted_evidence(&control)?;
        let trailing = vec![0xff];
        let descriptor = Value::Array(vec![
            integer(u64::try_from(trailing.len()).map_err(|_| AdapterError::ProtocolFailure)?),
            Value::Bytes(domain_digest(OUTPUT_DOMAIN, &trailing).to_vec()),
        ]);
        let mut fields = rewrite_provider_result(&evidence.fields, |result| {
            result[5] = descriptor.clone();
        })?;
        fields[11] = descriptor;
        let (control, _) = protocol_record("SLY1", fields, false)?;
        assert_eq!(
            decode_reply(&control, &trailing, &encoded, [14; 32], 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        Ok(())
    }

    #[test]
    fn provider_result_closes_pre_and_post_admission_error_branches() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let unavailable = unavailable_reply(&encoded, [14; 32], 2)?;
        let document = decode_canonical_with_limit(&unavailable, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&document).map_err(|_| AdapterError::ProtocolFailure)?;
        let fields = array_values(&wrapper[0])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();

        for result in [Value::Null, Value::Bytes(b"not-cbor".to_vec())] {
            let mut changed = fields.clone();
            changed[7] = result;
            assert_eq!(
                decode_provider_result(&changed, &[], &encoded, 1024),
                Err(AdapterError::ProtocolFailure)
            );
        }
        let mismatched = rewrite_provider_result(&fields, |result| {
            result[2] = Value::Bytes(vec![99; 16]);
        })?;
        assert_eq!(
            decode_provider_result(&mismatched, &[], &encoded, 1024),
            Err(AdapterError::ProtocolFailure)
        );
        assert_eq!(
            decode_provider_result(&fields, &[1], &encoded, 1024),
            Err(AdapterError::ProtocolFailure)
        );

        let (control, trailing, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let evidence = admitted_evidence(&control)?;
        let mismatched = rewrite_provider_result(&evidence.fields, |result| {
            result[5] = Value::Array(vec![integer(1), Value::Bytes(vec![99; 32])]);
        })?;
        assert_eq!(
            decode_provider_result(&mismatched, &trailing, &encoded, 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        Ok(())
    }

    #[test]
    fn identifiable_post_admission_result_aborts_before_evidence_is_decoded(
    ) -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, trailing, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let mut fields = admitted_evidence(&control)?.fields;
        fields[2] = Value::Bytes(vec![99; 16]);
        fields[8] = Value::Null;
        fields[9] = Value::Null;
        let (control, _) = protocol_record("SLY1", fields, false)?;
        assert_eq!(
            decode_reply(&control, &trailing, &encoded, [14; 32], 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        Ok(())
    }

    #[test]
    fn admitted_reply_rejects_each_result_identity_and_noncompleted_output(
    ) -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, _, _) = admitted_reply(&encoded, [14; 32], 1)?;
        let evidence = admitted_evidence(&control)?;

        assert_eq!(
            decode_provider_result(&evidence.fields, &[], &encoded, 1024),
            Ok(DecodedSelectorReply {
                observation: Ok(SubjectObservation {
                    result: SubjectResult::Unavailable,
                    usage: ResourceUsage::default(),
                }),
                provenance: Some(evidence.receipt.receipt_digest()),
            })
        );
        for index in [2_usize, 3] {
            let fields = rewrite_provider_result(&evidence.fields, |result| {
                result[index] = Value::Bytes(vec![99; 16]);
            })?;
            assert_eq!(
                decode_provider_result(&fields, &[], &encoded, 1024),
                Err(AdapterError::AuthenticatedEvidenceFailure)
            );
        }

        let mut descriptor = evidence.fields.clone();
        descriptor[11] = Value::Array(vec![integer(0), Value::Bytes(vec![0; 32])]);
        assert_eq!(
            decode_provider_result(&descriptor, &[], &encoded, 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        assert_eq!(
            decode_provider_result(&evidence.fields, &[1], &encoded, 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        Ok(())
    }

    #[test]
    fn sly1_rejects_outer_identity_digest_and_evidence_shape_mismatches() -> Result<(), AdapterError>
    {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, trailing, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let decoded = decode_canonical_with_limit(&control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&decoded).map_err(|_| AdapterError::ProtocolFailure)?;
        let unsigned = array_values(&wrapper[0]).map_err(|_| AdapterError::ProtocolFailure)?;
        for index in [1_usize, 2, 3, 4, 6] {
            let mut changed = unsigned.to_vec();
            changed[index] = integer(99);
            let (changed, _) = protocol_record("SLY1", changed, false)?;
            assert_eq!(
                decode_reply(&changed, &trailing, &encoded, [14; 32], 1024),
                Err(AdapterError::AuthenticatedEvidenceFailure)
            );
        }
        let mut changed = unsigned.to_vec();
        changed[8] = Value::Null;
        let (changed, _) = protocol_record("SLY1", changed, false)?;
        assert_eq!(
            decode_reply(&changed, &trailing, &encoded, [14; 32], 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        let unavailable = unavailable_reply(&encoded, [14; 32], 2)?;
        assert_eq!(
            decode_reply(&unavailable, &[1], &encoded, [14; 32], 1024),
            Err(AdapterError::ProtocolFailure)
        );
        Ok(())
    }

    #[test]
    fn sly1_rejects_malformed_envelope_and_identity_types() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, trailing, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let decoded = decode_canonical_with_limit(&control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&decoded).map_err(|_| AdapterError::ProtocolFailure)?;
        let fields = array_values(&wrapper[0]).map_err(|_| AdapterError::ProtocolFailure)?;

        for index in 0..=7 {
            let mut changed = fields.to_vec();
            changed[index] = Value::Null;
            let (changed, _) = protocol_record("SLY1", changed, false)?;
            assert_eq!(
                decode_reply(&changed, &trailing, &encoded, [14; 32], 1024),
                Err(AdapterError::AuthenticatedEvidenceFailure)
            );
        }
        for malformed in [
            Value::Null,
            Value::Array(vec![Value::Null]),
            Value::Array(vec![Value::Null, Value::Bytes(vec![1; 32])]),
        ] {
            let bytes = encode_with_limit(&malformed, CONTROL_LIMIT)
                .map_err(|_| AdapterError::ProtocolFailure)?;
            assert_eq!(
                decode_reply(&bytes, &trailing, &encoded, [14; 32], 1024),
                Err(AdapterError::ProtocolFailure)
            );
        }
        let malformed = Value::Array(vec![wrapper[0].clone(), Value::Null]);
        let bytes = encode_with_limit(&malformed, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        assert_eq!(
            decode_reply(&bytes, &trailing, &encoded, [14; 32], 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        let malformed_local = local_error_with_fields(vec![Value::Text("SLE1".to_owned())])?;
        assert_eq!(
            decode_reply(&malformed_local, &[], &encoded, [14; 32], 1024),
            Err(AdapterError::ProtocolFailure)
        );
        for index in [5_usize, 7] {
            let mut changed = fields.to_vec();
            changed[index] = Value::Bytes(b"not-cbor".to_vec());
            let (changed, _) = protocol_record("SLY1", changed, false)?;
            assert_eq!(
                decode_reply(&changed, &trailing, &encoded, [14; 32], 1024),
                Err(AdapterError::AuthenticatedEvidenceFailure)
            );
        }
        Ok(())
    }

    #[test]
    fn sly1_preserves_pre_admission_failure_and_closes_missing_bound_execute_request(
    ) -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let unavailable = unavailable_reply(&encoded, [14; 32], 2)?;
        let document = decode_canonical_with_limit(&unavailable, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&document).map_err(|_| AdapterError::ProtocolFailure)?;
        let mut fields = array_values(&wrapper[0])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();
        fields[5] = Value::Null;
        let (control, _) = protocol_record("SLY1", fields, false)?;
        assert_eq!(
            decode_reply(&control, &[], &encoded, [14; 32], 1024),
            Err(AdapterError::ProtocolFailure)
        );

        let (admitted, trailing, _) = admitted_reply(&encoded, [14; 32], 0)?;
        for spx in [Value::Null, Value::Bytes(b"not-canonical-spx".to_vec())] {
            let mut fields = admitted_evidence(&admitted)?.fields;
            fields[5] = spx;
            assert_eq!(
                decode_provider_result(&fields, &trailing, &encoded, 1024),
                Err(AdapterError::AuthenticatedEvidenceFailure)
            );
        }
        Ok(())
    }

    #[test]
    fn sly1_rejects_wrong_execute_authority_and_output_descriptor() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, trailing, _) = admitted_reply(&encoded, [14; 32], 0)?;
        assert_eq!(
            decode_reply(&control, &trailing, &encoded, [99; 32], 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        assert_eq!(
            decode_reply(&control, &trailing, &encoded, [14; 32], 0),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        let decoded = decode_canonical_with_limit(&control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&decoded).map_err(|_| AdapterError::ProtocolFailure)?;
        let mut fields = array_values(&wrapper[0])
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();
        fields[11] = Value::Array(vec![integer(0), Value::Bytes(vec![0; 32])]);
        let (changed, _) = protocol_record("SLY1", fields, false)?;
        assert_eq!(
            decode_reply(&changed, &trailing, &encoded, [14; 32], 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        Ok(())
    }

    #[test]
    fn sly1_provider_error_is_closed_and_requires_absent_evidence() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (provider_error, _) = protocol_record(
            "SPE1",
            vec![
                Value::Text("SPE1".to_owned()),
                integer(1),
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
                integer(0),
                Value::Null,
                Value::Text("runtime-key".to_owned()),
            ],
            true,
        )?;
        let fields = vec![
            Value::Text("SLY1".to_owned()),
            integer(1),
            Value::Bytes(encoded.provider_request_id.to_vec()),
            Value::Bytes(encoded.attempt_id.to_vec()),
            Value::Bytes(encoded.digest.to_vec()),
            Value::Bytes(execute_request(&encoded, [14; 32])?),
            integer(1),
            Value::Bytes(provider_error),
            Value::Null,
            Value::Null,
            Value::Array(Vec::new()),
            Value::Null,
        ];
        let (control, _) = protocol_record("SLY1", fields.clone(), false)?;
        assert_eq!(
            decode_reply(&control, &[], &encoded, [14; 32], 1024),
            Ok(DecodedSelectorReply {
                observation: Err(AdapterError::ProtocolFailure),
                provenance: None,
            })
        );
        let spx_bytes = execute_request(&encoded, [14; 32])?;
        let spx = SandboxExecuteRequest::from_canonical_cbor(&spx_bytes)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        for index in 2..=5 {
            let mut error_fields = vec![
                Value::Text("SPE1".to_owned()),
                integer(1),
                integer(1),
                Value::Bytes(encoded.provider_request_id.to_vec()),
                Value::Bytes(spx.request_digest.to_vec()),
                Value::Bytes(encoded.attempt_id.to_vec()),
                integer(0),
                Value::Null,
                Value::Text("runtime-key".to_owned()),
            ];
            error_fields[index] = match index {
                2 => integer(0),
                3 | 5 => Value::Bytes(vec![99; 16]),
                4 => Value::Bytes(vec![99; 32]),
                _ => return Err(AdapterError::ProtocolFailure),
            };
            let (error, _) = protocol_record("SPE1", error_fields, true)?;
            let mut changed = fields.clone();
            changed[5] = Value::Bytes(spx_bytes.clone());
            changed[7] = Value::Bytes(error);
            let (changed, _) = protocol_record("SLY1", changed, false)?;
            assert_eq!(
                decode_reply(&changed, &[], &encoded, [14; 32], 1024),
                Err(AdapterError::ProtocolFailure)
            );
        }
        let mut malformed_error = fields.clone();
        malformed_error[7] = Value::Bytes(b"not-cbor".to_vec());
        let (control, _) = protocol_record("SLY1", malformed_error, false)?;
        assert_eq!(
            decode_reply(&control, &[], &encoded, [14; 32], 1024),
            Err(AdapterError::ProtocolFailure)
        );
        let mut wrong_type_error = fields.clone();
        wrong_type_error[7] = Value::Null;
        let (control, _) = protocol_record("SLY1", wrong_type_error, false)?;
        assert_eq!(
            decode_reply(&control, &[], &encoded, [14; 32], 1024),
            Err(AdapterError::ProtocolFailure)
        );
        let mut with_evidence = fields;
        with_evidence[8] = Value::Bytes(vec![1]);
        let (control, _) = protocol_record("SLY1", with_evidence, false)?;
        assert_eq!(
            decode_reply(&control, &[], &encoded, [14; 32], 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        Ok(())
    }

    #[test]
    fn sly1_rejects_each_spx_identity_and_authority_mismatch() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, trailing, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let evidence = admitted_evidence(&control)?;
        for index in [2_usize, 3, 4, 20, 21] {
            let changed = rewrite_spx(&evidence.fields, |spx| {
                match index {
                    2 => {
                        let Value::Array(authority) = &mut spx[2] else {
                            return Err(AdapterError::ProtocolFailure);
                        };
                        authority[0] = Value::Bytes(vec![99; 16]);
                    }
                    3 => spx[3] = Value::Bytes(vec![99; 16]),
                    4 => spx[4] = Value::Bytes(vec![99; 32]),
                    20 => {
                        let Value::Array(descriptor) = &mut spx[20] else {
                            return Err(AdapterError::ProtocolFailure);
                        };
                        descriptor[1] = Value::Bytes(vec![99; 32]);
                    }
                    21 => {
                        let Value::Array(descriptor) = &mut spx[20] else {
                            return Err(AdapterError::ProtocolFailure);
                        };
                        descriptor[0] = integer(0);
                    }
                    _ => return Err(AdapterError::ProtocolFailure),
                }
                Ok(())
            })?;
            assert_eq!(
                decode_reply(&changed, &trailing, &encoded, [14; 32], 1024),
                Err(AdapterError::AuthenticatedEvidenceFailure)
            );
        }
        let document = decode_canonical_with_limit(&control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let mut wrapper = array_values(&document)
            .map_err(|_| AdapterError::ProtocolFailure)?
            .to_vec();
        wrapper[1] = Value::Bytes(vec![99; 32]);
        let malformed = encode_with_limit(&Value::Array(wrapper), CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        assert_eq!(
            decode_reply(&malformed, &trailing, &encoded, [14; 32], 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        Ok(())
    }

    fn relations(
        evidence: &AdmittedEvidence,
        grant: &AdmissionGrant,
        receipt: &SandboxProviderReceipt,
        spx: &SandboxExecuteRequest,
    ) -> bool {
        evidence_relations_hold(
            (&evidence.result, grant, receipt),
            spx,
            (&grant.authority, &receipt.authority),
        )
    }

    #[test]
    fn a_receipt_binds_at_most_one_transcript_per_plan() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, _, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let evidence = admitted_evidence(&control)?;
        let mut spx = SandboxExecuteRequest::from_canonical_cbor(bytes(&evidence.fields[5])?)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let mut receipt = evidence.receipt.clone();
        let mut grant = evidence.grant.clone();
        // The relation helpers compare fields and do not verify the SPR1
        // digest, so an unsealed tamper isolates the guard in the chain.
        assert!(transcripts_fit_plans(&receipt, &spx));
        assert!(relations(&evidence, &grant, &receipt, &spx));
        receipt.release1_digest = Some([8; 32]);
        receipt.network_transcript_digests = vec![[1; 32]];
        assert!(!transcripts_fit_plans(&receipt, &spx));
        assert!(!relations(&evidence, &grant, &receipt, &spx));
        spx.network_plans = vec![NetworkExchangePlan {
            exchange_id: [2; 16],
            occurrence: 0,
            capability_id: "network".to_owned(),
            request_length: 1,
            request_digest: [3; 32],
            response_maximum: 1,
            expected_response_digest: [4; 32],
            retention_policy_digest: [5; 32],
            plan_digest: [6; 32],
        }];
        grant.exchange_plan_digests = vec![[6; 32]];
        assert!(transcripts_fit_plans(&receipt, &spx));
        assert!(relations(&evidence, &grant, &receipt, &spx));
        // No exchange happens before the release (R16 §3.3 change C).
        receipt.release1_digest = None;
        assert!(!transcripts_fit_plans(&receipt, &spx));
        assert!(!relations(&evidence, &grant, &receipt, &spx));
        receipt.network_transcript_digests.clear();
        assert!(transcripts_fit_plans(&receipt, &spx));
        // More transcripts than plans, after the release.
        receipt.release1_digest = Some([8; 32]);
        receipt.network_transcript_digests = vec![[1; 32], [7; 32]];
        assert!(!transcripts_fit_plans(&receipt, &spx));
        Ok(())
    }

    #[test]
    fn evidence_relationships_reject_each_cross_record_mismatch() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, _, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let evidence = admitted_evidence(&control)?;
        assert_eq!(
            validate_evidence(
                &evidence.fields,
                &evidence.result,
                &evidence.grant,
                &evidence.receipt,
            ),
            Ok(())
        );

        // Fields 7 to 10 are bound to the self-digested SPR1 only by
        // `receipt_matches_grant`.
        for field in 0..11 {
            let mut grant = evidence.grant.clone();
            match field {
                0 => grant.request_id = [99; 16],
                1 => grant.attempt_id = [99; 16],
                2 => grant.runtime_attestation_key_id = "other-key".to_owned(),
                3 => grant.authority.fixture_digest = [99; 32],
                4 => grant.input_digest = [99; 32],
                5 => grant.expected_launch_policy_digest = [99; 32],
                6 => grant.exchange_plan_digests = vec![[99; 32]],
                7 => grant.trust_epoch = 99,
                8 => grant.revocation_epoch = 99,
                9 => grant.policy_epoch = 99,
                10 => grant.elm1_digest = [99; 32],
                _ => return Err(AdapterError::ProtocolFailure),
            }
            assert_eq!(
                validate_evidence(
                    &evidence.fields,
                    &evidence.result,
                    &grant,
                    &evidence.receipt,
                ),
                Err(AdapterError::ProtocolFailure)
            );
        }

        for field in 0..7 {
            let mut receipt = evidence.receipt.clone();
            match field {
                0 => receipt.attempt_id = [99; 16],
                1 => receipt.authority.agr1_digest = [99; 32],
                2 => receipt.runtime_attestation_key_id = "other-key".to_owned(),
                3 => receipt.authority.spm1_digest = [99; 32],
                4 => receipt.trust_epoch = 99,
                5 => receipt.hcp1_digest = [99; 32],
                6 => receipt.elm1_digest = [99; 32],
                _ => return Err(AdapterError::ProtocolFailure),
            }
            assert_eq!(
                validate_evidence(
                    &evidence.fields,
                    &evidence.result,
                    &evidence.grant,
                    &receipt,
                ),
                Err(AdapterError::ProtocolFailure)
            );
        }

        // A transcript with no plan to bind it: the same guard, reached
        // through `validate_evidence`.
        let mut receipt = evidence.receipt.clone();
        receipt.network_transcript_digests = vec![[99; 32]];
        assert_eq!(
            validate_evidence(
                &evidence.fields,
                &evidence.result,
                &evidence.grant,
                &receipt,
            ),
            Err(AdapterError::ProtocolFailure)
        );

        for field in 0..4 {
            let mut result = evidence.result.clone();
            match field {
                0 => result.agr1_digest = Some([99; 32]),
                1 => result.spr1_digest = Some([99; 32]),
                2 => result.runtime_attestation_key_id = "other-key".to_owned(),
                3 => result.operational_events = vec![11],
                _ => return Err(AdapterError::ProtocolFailure),
            }
            assert_eq!(
                validate_evidence(
                    &evidence.fields,
                    &result,
                    &evidence.grant,
                    &evidence.receipt,
                ),
                Err(AdapterError::ProtocolFailure)
            );
        }
        Ok(())
    }

    #[test]
    fn audit_chain_rejects_each_identity_order_link_and_event_mismatch() -> Result<(), AdapterError>
    {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, _, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let evidence = admitted_evidence(&control)?;
        for variant in 0_usize..6 {
            let index = usize::from(variant == 2);
            let changed = rewrite_audit(&evidence.fields, index, |record| match variant {
                0 => record[2] = Value::Bytes(vec![99; 16]),
                1 => {
                    record[3] = integer(1);
                    record[6] = Value::Bytes(vec![99; 32]);
                }
                2 => record[6] = Value::Bytes(vec![99; 32]),
                3 => record[7] = Value::Text("other-key".to_owned()),
                4 => record[4] = integer(10),
                5 => record[5] = Value::Array(vec![Value::Bytes(vec![99; 32]); 3]),
                _ => {}
            })?;
            assert_eq!(
                validate_evidence(
                    &changed,
                    &evidence.result,
                    &evidence.grant,
                    &evidence.receipt,
                ),
                Err(AdapterError::ProtocolFailure)
            );
        }
        for records in [Vec::new(), vec![Value::Null; 257]] {
            let mut changed = evidence.fields.clone();
            changed[10] = Value::Array(records);
            assert_eq!(
                validate_evidence(
                    &changed,
                    &evidence.result,
                    &evidence.grant,
                    &evidence.receipt,
                ),
                Err(AdapterError::ProtocolFailure)
            );
        }
        let mut truncated = evidence.fields.clone();
        let Value::Array(records) = &mut truncated[10] else {
            return Err(AdapterError::ProtocolFailure);
        };
        records.pop();
        assert_eq!(
            validate_evidence(
                &truncated,
                &evidence.result,
                &evidence.grant,
                &evidence.receipt,
            ),
            Err(AdapterError::ProtocolFailure)
        );
        Ok(())
    }

    #[test]
    fn audit_authority_accepts_ready_without_release_only() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, _, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let evidence = admitted_evidence(&control)?;
        let ready = evidence
            .receipt
            .ready1_digest
            .ok_or(AdapterError::ProtocolFailure)?;
        let (bytes, _) = audit_record(
            &encoded,
            0,
            13,
            vec![
                evidence.receipt.authority.agr1_digest,
                ready,
                evidence.receipt.kernel_observation_evidence,
            ],
            None,
        )?;
        let mut record = SandboxAuditRecord::from_canonical_cbor(&bytes)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let mut receipt = evidence.receipt;
        receipt.release1_digest = None;
        assert!(audit_authority_matches(&record, &receipt));
        receipt.release1_digest = Some([62; 32]);
        assert!(!audit_authority_matches(&record, &receipt));
        record.event_code = u8::MAX;
        assert!(!audit_authority_matches(&record, &receipt));
        Ok(())
    }

    #[test]
    fn audit_record_rejects_every_closed_shape_boundary() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        for event in 0_u8..=13 {
            let authority_count = if event == 12 { 4 } else { 3 };
            let authority = (1..=authority_count)
                .map(|value| [value; 32])
                .collect::<Vec<_>>();
            let (record, _) = audit_record(&encoded, 0, event, authority, None)?;
            SandboxAuditRecord::from_canonical_cbor(&record)
                .map_err(|_| AdapterError::ProtocolFailure)?;
        }

        let invalid = [
            (0, 14, vec![[1; 32]; 3], None),
            (0, 1, vec![[1; 32]; 2], None),
            (0, 1, vec![[0; 32], [1; 32], [2; 32]], None),
            (0, 1, vec![[1; 32]; 3], Some([1; 32])),
            (1, 1, vec![[1; 32]; 3], None),
            (1, 1, vec![[1; 32]; 3], Some([0; 32])),
        ];
        for (sequence, event, authority, previous) in invalid {
            let (record, _) = audit_record(&encoded, sequence, event, authority, previous)?;
            assert!(SandboxAuditRecord::from_canonical_cbor(&record).is_err());
        }
        Ok(())
    }

    #[test]
    fn admitted_reply_rejects_malformed_evidence_types() -> Result<(), AdapterError> {
        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (control, trailing, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let evidence = admitted_evidence(&control)?;

        for index in 7..=11 {
            let mut changed = evidence.fields.clone();
            changed[index] = Value::Null;
            assert_eq!(
                decode_provider_result(&changed, &trailing, &encoded, 1024),
                Err(AdapterError::AuthenticatedEvidenceFailure)
            );
        }
        for index in [7_usize, 8, 9] {
            let mut changed = evidence.fields.clone();
            changed[index] = Value::Bytes(b"not-cbor".to_vec());
            assert_eq!(
                decode_provider_result(&changed, &trailing, &encoded, 1024),
                Err(AdapterError::AuthenticatedEvidenceFailure)
            );
        }
        let mut malformed_audit = evidence.fields.clone();
        malformed_audit[10] = Value::Array(vec![Value::Null]);
        assert_eq!(
            decode_provider_result(&malformed_audit, &trailing, &encoded, 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        let mut malformed_audit_record = evidence.fields.clone();
        malformed_audit_record[10] = Value::Array(vec![Value::Bytes(b"not-cbor".to_vec())]);
        assert_eq!(
            decode_provider_result(&malformed_audit_record, &trailing, &encoded, 1024),
            Err(AdapterError::AuthenticatedEvidenceFailure)
        );
        for descriptor in [
            Value::Array(vec![Value::Null, Value::Bytes(vec![1; 32])]),
            Value::Array(vec![integer(0), Value::Null]),
        ] {
            let mut changed = evidence.fields.clone();
            changed[11] = descriptor;
            assert_eq!(
                decode_provider_result(&changed, &trailing, &encoded, 1024),
                Err(AdapterError::AuthenticatedEvidenceFailure)
            );
        }
        Ok(())
    }

    #[test]
    fn output_and_absent_evidence_validators_close_every_field() -> Result<(), AdapterError> {
        let trailing = [1_u8, 2, 3];
        let valid = Value::Array(vec![
            integer(3),
            Value::Bytes(domain_digest(OUTPUT_DOMAIN, &trailing).to_vec()),
        ]);
        assert_eq!(
            validate_output_descriptor(&valid, &trailing),
            Ok(PayloadDescriptor {
                byte_length: 3,
                digest: domain_digest(OUTPUT_DOMAIN, &trailing),
            })
        );
        for invalid in [
            Value::Null,
            Value::Array(vec![
                integer(2),
                Value::Bytes(domain_digest(OUTPUT_DOMAIN, &trailing).to_vec()),
            ]),
            Value::Array(vec![integer(3), Value::Bytes(vec![0; 32])]),
        ] {
            assert_eq!(
                validate_output_descriptor(&invalid, &trailing),
                Err(AdapterError::ProtocolFailure)
            );
        }

        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let control = unavailable_reply(&encoded, [14; 32], 2)?;
        let document = decode_canonical_with_limit(&control, CONTROL_LIMIT)
            .map_err(|_| AdapterError::ProtocolFailure)?;
        let wrapper = array_values(&document).map_err(|_| AdapterError::ProtocolFailure)?;
        let fields = array_values(&wrapper[0]).map_err(|_| AdapterError::ProtocolFailure)?;
        assert_eq!(require_absent_evidence(fields, &[]), Ok(()));
        for index in 8..=11 {
            let mut changed = fields.to_vec();
            changed[index] = if index == 10 {
                Value::Array(vec![Value::Null])
            } else {
                Value::Bytes(vec![1])
            };
            assert_eq!(
                require_absent_evidence(&changed, &[]),
                Err(AdapterError::ProtocolFailure)
            );
        }
        let mut malformed_records = fields.to_vec();
        malformed_records[10] = Value::Null;
        assert_eq!(
            require_absent_evidence(&malformed_records, &[]),
            Err(AdapterError::ProtocolFailure)
        );
        assert_eq!(
            require_absent_evidence(fields, &[1]),
            Err(AdapterError::ProtocolFailure)
        );
        Ok(())
    }

    #[test]
    fn sly1_enforces_sandbox_requirement_authority_binding() -> Result<(), AdapterError> {
        use crate::evaluator_protocol::RequiredProviderCapability;

        let encoded = encode_request(&request(), b"evr1", &attempt(), 0)?;
        let (admitted_control, trailing, _) = admitted_reply(&encoded, [14; 32], 0)?;
        let pre_control = unavailable_reply(&encoded, [14; 32], 2)?;

        let matching = SandboxRequirement {
            required_provider_capability: RequiredProviderCapability {
                capability_id: "sandbox.execute".to_owned(),
                capability_version: 1,
                minimum_strength: 1,
            },
            lps1_digest: [26; 32],
            sim1_digest: [27; 32],
            apt1_digest: [12; 32],
            policy_epoch: 1,
        };
        assert!(decode_reply_with_requirement(
            &admitted_control,
            &trailing,
            &encoded,
            [14; 32],
            Some(&matching),
            1024,
        )
        .is_ok());
        assert!(decode_reply_with_requirement(
            &pre_control,
            &[],
            &encoded,
            [14; 32],
            Some(&matching),
            1024,
        )
        .is_ok());

        for mutate in [
            |req: &mut SandboxRequirement| req.sim1_digest = [99; 32],
            |req: &mut SandboxRequirement| req.lps1_digest = [99; 32],
            |req: &mut SandboxRequirement| req.apt1_digest = [99; 32],
        ] {
            let mut mismatched = matching.clone();
            mutate(&mut mismatched);
            assert_eq!(
                decode_reply_with_requirement(
                    &admitted_control,
                    &trailing,
                    &encoded,
                    [14; 32],
                    Some(&mismatched),
                    1024,
                ),
                Err(AdapterError::AuthenticatedEvidenceFailure)
            );
            assert_eq!(
                decode_reply_with_requirement(
                    &pre_control,
                    &[],
                    &encoded,
                    [14; 32],
                    Some(&mismatched),
                    1024,
                ),
                Err(AdapterError::ProtocolFailure)
            );
        }
        Ok(())
    }
}
