//! The request-issued record and the V2 decision record of a model provider.

use super::model::{
    AgentDecisionRequestV2, ProviderInputV1, ReplayCheckV1, ReplaySlotV1, RequestKindV1,
    REQUEST_V2_LIMIT,
};
use super::wire::{
    array_of, bytes_of, canonical, domain_hash, record_start, write_list, write_optional,
    write_value, Decoded, Fields,
};
use super::{decode_array, write_bytes, write_uint, AgentDecisionError};
use ciborium::value::Value;

const ISSUED_LIMIT: usize = 1082;
const DECISION_V2_LIMIT: usize = 4096;
const EMBEDDED_LIMIT: usize = 2048;
/// Levels of arrays, few enough that a decision record holding them decodes.
const EMBEDDED_DEPTH: usize = 16;
const RESULT_LIMIT: usize = 320;
const ATTEMPT_LIMIT: usize = 256;
const MAX_ATTEMPTS: usize = 4;
const REFUSED_KIND: u8 = 4;

const ISSUED_MAGIC: [u8; 4] = *b"RIR1";
const DECISION_V2_MAGIC: [u8; 4] = *b"PDR2";

const ISSUED_DOMAIN: &[u8] = b"PiglorOS.RequestIssued.v1\0";
const DECISION_V2_DOMAIN: &[u8] = b"PiglorOS.DecisionRecord.v2\0";

/// Why a request pending at a Fork cut was not sent again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReissueRefusalV1 {
    ConsentChangedAtReissue,
    ContentUnavailable,
    ContentChangedAtReissue,
    StrictTierNoWords,
}

impl ReissueRefusalV1 {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::ConsentChangedAtReissue => 1,
            Self::ContentUnavailable => 2,
            Self::ContentChangedAtReissue => 3,
            Self::StrictTierNoWords => 4,
        }
    }

    const fn from_code(code: u8) -> Decoded<Self> {
        match code {
            1 => Ok(Self::ConsentChangedAtReissue),
            2 => Ok(Self::ContentUnavailable),
            3 => Ok(Self::ContentChangedAtReissue),
            4 => Ok(Self::StrictTierNoWords),
            _ => Err(AgentDecisionError::MalformedWire),
        }
    }
}

/// A request that was sent, or re-sent in a Fork when `parent` is set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IssuedRequestV1 {
    /// The bound input of a decision; a render has none.
    pub input: Option<ProviderInputV1>,
    /// The digest of the `PQR1` V2 or `SRQ1` request.
    pub request_digest: [u8; 32],
    pub check: ReplayCheckV1,
    pub integrity_tag: [u8; 32],
    /// The digest of the parent's `RIR1` record that this one re-issues.
    pub parent: Option<[u8; 32]>,
}

impl IssuedRequestV1 {
    fn is_consistent(&self) -> bool {
        let check = &self.check;
        self.input
            .as_ref()
            .map_or(check.slot.kind == RequestKindV1::Render, |input| {
                check.slot.kind == RequestKindV1::Decision
                    && input.slot == check.slot
                    && input.content_root_digest == check.content.root
                    && input.seed_draw == check.seed_draw
                    && input.configuration == check.closure
            })
    }

    fn encode(&self) -> Vec<u8> {
        let length = 6 + usize::from(self.input.is_some()) + usize::from(self.parent.is_some());
        let kind = u64::from(self.input.is_none()) + 2 * u64::from(self.parent.is_some());
        let mut output = record_start(length, ISSUED_MAGIC, 1);
        write_uint(&mut output, kind);
        if let Some(input) = &self.input {
            output.extend(input.encode());
        }
        write_bytes(&mut output, &self.request_digest);
        output.extend(self.check.encode());
        write_bytes(&mut output, &self.integrity_tag);
        if let Some(parent) = &self.parent {
            write_bytes(&mut output, parent);
        }
        output
    }

    fn from_fields(mut fields: Fields, kind: u8) -> Decoded<Self> {
        let input = kind
            .is_multiple_of(2)
            .then(|| fields.value().and_then(ProviderInputV1::read))
            .transpose()?;
        Ok(Self {
            input,
            request_digest: fields.bytes()?,
            check: fields.value().and_then(ReplayCheckV1::read)?,
            integrity_tag: fields.bytes()?,
            parent: (kind >= 2).then(|| fields.bytes()).transpose()?,
        })
    }
}

/// A re-issue that sent nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RefusedReissueV1 {
    pub parent: [u8; 32],
    pub slot: ReplaySlotV1,
    pub reason: ReissueRefusalV1,
}

impl RefusedReissueV1 {
    fn is_consistent(&self) -> bool {
        self.reason != ReissueRefusalV1::StrictTierNoWords
            || self.slot.kind == RequestKindV1::Render
    }

    fn encode(&self) -> Vec<u8> {
        let mut output = record_start(6, ISSUED_MAGIC, 1);
        write_uint(&mut output, u64::from(REFUSED_KIND));
        write_bytes(&mut output, &self.parent);
        self.slot.write(&mut output);
        write_uint(&mut output, u64::from(self.reason.code()));
        output
    }

    fn from_fields(mut fields: Fields) -> Decoded<Self> {
        Ok(Self {
            parent: fields.bytes()?,
            slot: fields.value().and_then(ReplaySlotV1::read)?,
            reason: fields.int().and_then(ReissueRefusalV1::from_code)?,
        })
    }
}

/// The forms of a request-issued record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestIssuedV1 {
    Issued(Box<IssuedRequestV1>),
    Refused(RefusedReissueV1),
}

/// `RIR1`: the record committed in the Tick that issues a provider request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestIssuedRecordV1(RequestIssuedV1);

impl RequestIssuedRecordV1 {
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] when the request
    /// kind, the bound input, the check or the refusal reason do not agree.
    pub fn try_new(body: RequestIssuedV1) -> Result<Self, AgentDecisionError> {
        let consistent = match &body {
            RequestIssuedV1::Issued(issued) => issued.is_consistent(),
            RequestIssuedV1::Refused(refused) => refused.is_consistent(),
        };
        consistent
            .then_some(Self(body))
            .ok_or(AgentDecisionError::InconsistentModelRecord)
    }

    #[must_use]
    pub const fn body(&self) -> &RequestIssuedV1 {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match &self.0 {
            RequestIssuedV1::Issued(issued) => issued.encode(),
            RequestIssuedV1::Refused(refused) => refused.encode(),
        }
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical or inconsistent input.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, ISSUED_LIMIT)?;
        fields.header()?;
        let kind: u8 = fields.int()?;
        let body = if kind == REFUSED_KIND {
            RequestIssuedV1::Refused(RefusedReissueV1::from_fields(fields)?)
        } else {
            RequestIssuedV1::Issued(Box::new(IssuedRequestV1::from_fields(fields, kind)?))
        };
        let record = Self::try_new(body)?;
        canonical(input, record, Self::encode)
    }

    /// The digest a re-issue names its parent record by.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        domain_hash(ISSUED_DOMAIN, &self.encode())
    }
}

/// A record nested in a decision record whose own schema its provider defines.
///
/// It holds one canonical array of integers, byte strings, text, booleans,
/// nulls and arrays at most 16 deep, so floats, maps and tags cannot enter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EmbeddedRecordV1(Vec<u8>);

impl TryFrom<Vec<u8>> for EmbeddedRecordV1 {
    type Error = AgentDecisionError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        let elements = Value::Array(decode_array(&value, EMBEDDED_LIMIT)?);
        let mut exact = Vec::new();
        write_value(&mut exact, &elements, EMBEDDED_DEPTH)?;
        (exact == value)
            .then_some(Self(value))
            .ok_or(AgentDecisionError::MalformedWire)
    }
}

impl EmbeddedRecordV1 {
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn write(&self, output: &mut Vec<u8>) {
        output.extend_from_slice(&self.0);
    }

    fn read(value: Value) -> Decoded<Self> {
        let elements = Value::Array(array_of(value)?);
        let mut output = Vec::new();
        write_value(&mut output, &elements, EMBEDDED_DEPTH)?;
        Self::try_from(output)
    }
}

/// The request a decision record answers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProviderRequestV2 {
    Decision {
        request: Box<AgentDecisionRequestV2>,
        input: Box<ProviderInputV1>,
    },
    /// An `SRQ1` render request and its request hash.
    Render {
        request: EmbeddedRecordV1,
        request_hash: [u8; 32],
    },
}

/// The fields of a `PDR2` record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionRecordFieldsV2 {
    pub request: ProviderRequestV2,
    /// Set when the record itself re-issues a request pending at a Fork cut.
    pub reissued_in_place: bool,
    pub integrity_tag: [u8; 32],
    pub slot: ReplaySlotV1,
    pub response_digest: Option<[u8; 32]>,
    pub result: EmbeddedRecordV1,
    pub attempts: Vec<EmbeddedRecordV1>,
}

impl DecisionRecordFieldsV2 {
    fn request_agrees(&self) -> bool {
        match &self.request {
            ProviderRequestV2::Decision { request, input } => {
                self.slot.kind == RequestKindV1::Decision
                    && input.slot == self.slot
                    && request.binds(input)
                    && request.encode().len() <= REQUEST_V2_LIMIT
            }
            ProviderRequestV2::Render { .. } => self.slot.kind == RequestKindV1::Render,
        }
    }

    fn items_fit(&self) -> bool {
        self.result.as_bytes().len() <= RESULT_LIMIT
            && self.attempts.len() <= MAX_ATTEMPTS
            && self
                .attempts
                .iter()
                .all(|attempt| attempt.as_bytes().len() <= ATTEMPT_LIMIT)
    }
}

/// `PDR2`: the decision record of a model provider, in its decision or render form.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionRecordV2(DecisionRecordFieldsV2);

impl DecisionRecordV2 {
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] when the request,
    /// input and slot do not agree, or a nested record or the attempt count is
    /// over its bound.
    pub fn try_new(fields: DecisionRecordFieldsV2) -> Result<Self, AgentDecisionError> {
        (fields.request_agrees() && fields.items_fit())
            .then_some(Self(fields))
            .ok_or(AgentDecisionError::InconsistentModelRecord)
    }

    #[must_use]
    pub const fn fields(&self) -> &DecisionRecordFieldsV2 {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let fields = &self.0;
        let render = matches!(fields.request, ProviderRequestV2::Render { .. });
        let form = u64::from(render) + 2 * u64::from(fields.reissued_in_place);
        let length = 11 - usize::from(render);
        let mut output = record_start(length, DECISION_V2_MAGIC, 2);
        write_uint(&mut output, form);
        match &fields.request {
            ProviderRequestV2::Decision { request, input } => {
                output.extend(request.encode());
                write_bytes(&mut output, &request.hash());
                output.extend(input.encode());
            }
            ProviderRequestV2::Render {
                request,
                request_hash,
            } => {
                request.write(&mut output);
                write_bytes(&mut output, request_hash);
            }
        }
        write_bytes(&mut output, &fields.integrity_tag);
        fields.slot.write(&mut output);
        write_optional(&mut output, fields.response_digest, |digest, output| {
            write_bytes(output, &digest);
        });
        fields.result.write(&mut output);
        write_list(&mut output, &fields.attempts, EmbeddedRecordV1::write);
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical or inconsistent input.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, DECISION_V2_LIMIT)?;
        fields.header()?;
        let form: u8 = fields.int()?;
        let request = if form.is_multiple_of(2) {
            read_decision_request(&mut fields)?
        } else {
            read_render_request(&mut fields)?
        };
        let record = Self::try_new(DecisionRecordFieldsV2 {
            request,
            reissued_in_place: form >= 2,
            integrity_tag: fields.bytes()?,
            slot: fields.value().and_then(ReplaySlotV1::read)?,
            response_digest: fields.optional(bytes_of)?,
            result: fields.value().and_then(EmbeddedRecordV1::read)?,
            attempts: fields.list(EmbeddedRecordV1::read)?,
        })?;
        canonical(input, record, Self::encode)
    }

    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        domain_hash(DECISION_V2_DOMAIN, &self.encode())
    }
}

fn read_decision_request(fields: &mut Fields) -> Decoded<ProviderRequestV2> {
    let values = fields.value().and_then(array_of)?;
    let request = AgentDecisionRequestV2::read(&values)?;
    fields.value()?;
    let input = fields.value().and_then(ProviderInputV1::read)?;
    Ok(ProviderRequestV2::Decision {
        request: Box::new(request),
        input: Box::new(input),
    })
}

fn read_render_request(fields: &mut Fields) -> Decoded<ProviderRequestV2> {
    Ok(ProviderRequestV2::Render {
        request: fields.value().and_then(EmbeddedRecordV1::read)?,
        request_hash: fields.bytes()?,
    })
}
