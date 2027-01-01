//! Offline check of a recorded client transcript and its canonical outcome.
//!
//! This module documents the encodings of the delegated client provider contract.
//!
//! # Transcript
//!
//! One JSON object with exactly these members; unknown members are refused:
//!
//! * `format`: `pigloros.client-transcript.v1`;
//! * `peer`: `real-gateway` or `stand-in`;
//! * `truncated`: `true` when the recorder could not record something in full;
//! * `exchanges`: in the order the recorder forwarded them, one at a time. Each has `n`
//!   (from 1, without gaps), `method`, `target` (path and query as sent), `headers` (pairs
//!   of name and value, connection headers left out), `body` (lower-case hex), `answer`
//!   (`null` when none reached the client, else `status`, `headers` and `body`) and
//!   `dropped` (`true` when the recorder withheld the answer; then `answer` is `null`, and
//!   at most one exchange says so).
//!
//! Limits: the file [`MAX_TRANSCRIPT_BYTES`], exchanges [`MAX_EXCHANGES`], each decoded
//! body [`MAX_BODY_BYTES`], headers of one message [`MAX_HEADERS`], a header name
//! [`MAX_HEADER_NAME_BYTES`], a header value [`MAX_HEADER_VALUE_BYTES`] and a target
//! [`MAX_TARGET_BYTES`].
//!
//! # Fixture rules
//!
//! One JSON object with `format` `pigloros.client-fixture-rules.v1`, `peer`,
//! `request_fields` (operation id to the JSON pointers of the request body that the outcome
//! keeps), `drop` and `label` (member names that the outcome leaves out or renames),
//! `refused_reads` (`operation`, `status` and optional `code` of each refused read the case
//! expects) and `lost_answers` (the operation ids of the exchanges whose answers the
//! recorder must have dropped; a transcript whose dropped exchanges differ fails).
//!
//! # How exchanges are read
//!
//! A request is valid when its method, path, declared parameters and body pass the schemas
//! of one served operation; an undeclared or repeated query parameter is refused, and so is
//! a second `Authorization`, `Content-Type`, `Idempotency-Key` or `x-piglor-actor-entity`
//! header. Targets are compared as the operation, its decoded path values and its decoded
//! query pairs, whatever their spelling or order. A number with a fraction or an exponent
//! is an `integer` only below 2^52, where its `f64` form still tells whole from not. The
//! actor is the `x-piglor-actor-entity` header. An `Idempotency-Key` keeps the exact bytes
//! of its body, while the other rules compare a body as its JSON value. A key retries a
//! request only where the operation declares it. Page cursors come from the `next_cursor`
//! and `knowledge_next_cursor` members of successful answers. Events are read from
//! successful `listEvents`, `submitAction` and `appendSignal` answers, and claim states
//! from the `state` of a successful `GET` answer.
//!
//! An answer is transient when it has status 500, 503 or 504 or is marked `retryable`; no
//! answer counts the same. Only a request other than a `GET` stays unsettled after one. A
//! `GET` that fails transiently is left out once the same request (method, target, actor and
//! body) succeeds later. Every other `GET` without a successful answer is a failed read: it
//! is recorded as a refused read when the fixture expects its operation, status and code,
//! and fails otherwise, at once when the answer is not transient and else at the end.
//!
//! # Stand-in answers
//!
//! Each recorded answer of a stand-in must be one its operation declares: the status (or
//! the `default` problem answer for 400 and above), the media type, the declared headers
//! and a JSON body that passes the schema. A `CBOR` body is not decoded. Answers of a real
//! Gateway are not checked.
//!
//! # Request limits
//!
//! Of the runtime limits in `x-pigloros-limits`, those a request shows by itself are
//! applied: `request_body_bytes`, `label_bytes` (as UTF-8 bytes of a `Label` or a
//! `DisplayLabel`) and, for the `payload` of `submitAction`, `event_payload_bytes`. The
//! limits that the contract states as schema keywords apply with the schemas. The others
//! depend on what the Gateway stores, on its own encodings or on time, and are not
//! checked: `proposed_action_payload_bytes`, `room_descriptor_bytes`,
//! `counterfactual_request_content_bytes`, `fork_depth`, `projection_fold_bytes`,
//! `export_read_bytes`, `export_bytes`, `evidence_declared_inputs`,
//! `action_idempotency_window`, the erasure limits, the stored payload of `appendSignal`
//! and every count and rate per principal, Timeline or store.
//!
//! # Canonical outcome
//!
//! Deterministic CBOR (map keys ordered by their encoded bytes, shortest number forms) of a
//! map with these members. Its digest is the plain BLAKE3 of these bytes.
//!
//! * `format`: `pigloros.client-outcome.v1`;
//! * `operations`: in first-attempt order, `operation`, then `status` and, for a problem,
//!   `code`, or `unsettled: true`; `fields` maps each listed pointer to its value;
//! * `events`: `event_type` with `payload`, or with `payload_hex` for an Event without a
//!   decoded payload, ordered by sequence, then by the bytes of the entry with every
//!   renamed value masked, then by Event id;
//! * `claims`: `operation`, `of` (the index in `operations` of the first one whose answer
//!   names the resource, else `null`), `state` and any `replay_claim`, ordered by `of`
//!   (`null` last) and then by entry bytes;
//! * `refused_reads`: each distinct `operation`, `status` and `code`, ordered by them.
//!
//! A renamed value becomes `label:N`, numbered from 1 by first appearance in the order
//! above; a list is renamed element by element and `null` stays `null`.
//!
//! # Error codes
//!
//! [`TranscriptRejectionV1::code`] and [`TranscriptSetupErrorV1::code`] name every one.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ciborium::value::Value as Cbor;
use serde::Deserialize;
use serde_json::{json, Map, Number, Value};

use crate::evaluator_protocol::encode_with_limit;

/// Largest transcript the checker reads.
pub const MAX_TRANSCRIPT_BYTES: usize = 64 * 1024 * 1024;
/// Most exchanges in one transcript.
pub const MAX_EXCHANGES: usize = 4096;
/// Largest decoded body of one request or answer.
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Most headers on one request or answer.
pub const MAX_HEADERS: usize = 64;
/// Longest header name.
pub const MAX_HEADER_NAME_BYTES: usize = 256;
/// Longest header value.
pub const MAX_HEADER_VALUE_BYTES: usize = 8192;
/// Longest request target.
pub const MAX_TARGET_BYTES: usize = 8192;

const TRANSCRIPT_FORMAT: &str = "pigloros.client-transcript.v1";
const RULES_FORMAT: &str = "pigloros.client-fixture-rules.v1";
const OUTCOME_FORMAT: &str = "pigloros.client-outcome.v1";
const BODY_SCHEMA: &str = "/requestBody/content/application~1json/schema";
const LABEL_SCHEMAS: [&str; 2] = [
    "urn:pigloros:gateway:v1:schema:label",
    "urn:pigloros:gateway:v1:schema:display-label",
];
/// Headers that a message may carry once.
const SINGLE_HEADERS: [&str; 4] = [
    "authorization",
    "content-type",
    "idempotency-key",
    "x-piglor-actor-entity",
];
/// From here on an `f64` no longer tells a whole number from one with a fraction.
const EXACT_FLOATS: f64 = 4_503_599_627_370_496.0;

/// Who the recorder talked to.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum TranscriptPeerV1 {
    /// A real Gateway.
    RealGateway,
    /// A stand-in that answers in place of a Gateway.
    StandIn,
}

/// Why a transcript counts as not executed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TranscriptUnavailableV1 {
    /// The transcript does not have its format.
    Unreadable,
    /// The transcript ends early or says that its recorder left something out.
    Truncated,
    /// The transcript is over one of its limits.
    OverLimit,
}

/// The rule a readable transcript breaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TranscriptRuleV1 {
    /// The recorder talked to another kind of peer than the fixture names.
    PeerMismatch,
    /// A request names no operation the contract serves.
    OperationNotServed,
    /// A request is not valid under the contract.
    InvalidRequest,
    /// An `Idempotency-Key` carries another method, target, actor or body.
    KeyReused,
    /// An unsettled request is sent again without its key.
    UnsettledResent,
    /// A request answered `unsupported-version` is sent again.
    UnsupportedVersionResent,
    /// A page cursor that no earlier answer gave.
    UnknownCursor,
    /// A read fails that the case does not expect.
    FailedRead,
    /// An answer that should hold Events does not, or a stand-in gives one that the contract
    /// does not allow.
    InvalidAnswer,
    /// Two reads of one Event differ.
    ConflictingEvent,
    /// The dropped exchanges differ from those the case drops.
    LostAnswerMismatch,
}

impl TranscriptRuleV1 {
    /// The stable error code of a transcript that broke the rule.
    const fn code(self) -> &'static str {
        match self {
            Self::PeerMismatch => "peer-mismatch",
            Self::OperationNotServed => "operation-not-served",
            Self::InvalidRequest => "invalid-request",
            Self::KeyReused => "idempotency-key-reused",
            Self::UnsettledResent => "unsettled-request-resent",
            Self::UnsupportedVersionResent => "unsupported-version-resent",
            Self::UnknownCursor => "unknown-cursor",
            Self::FailedRead => "failed-read",
            Self::InvalidAnswer => "invalid-answer",
            Self::ConflictingEvent => "conflicting-event",
            Self::LostAnswerMismatch => "lost-answer-mismatch",
        }
    }
}

/// Why a transcript has no canonical outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TranscriptRejectionV1 {
    /// The case is non-executed.
    Unavailable(TranscriptUnavailableV1),
    /// The case fails at exchange `n`, or at no exchange when `n` is 0.
    Fail {
        /// The broken rule.
        rule: TranscriptRuleV1,
        /// The number of the exchange.
        exchange: u64,
    },
}

impl TranscriptRejectionV1 {
    /// The stable error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unavailable(TranscriptUnavailableV1::Unreadable) => "transcript-unreadable",
            Self::Unavailable(TranscriptUnavailableV1::Truncated) => "transcript-truncated",
            Self::Unavailable(TranscriptUnavailableV1::OverLimit) => "transcript-over-limit",
            Self::Fail { rule, .. } => rule.code(),
        }
    }
}

/// An input of the checker itself that it cannot use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TranscriptSetupErrorV1 {
    /// The Gateway contract is unreadable or uses something the checker does not support.
    Contract,
    /// The fixture rules do not have their format.
    Rules,
}

impl TranscriptSetupErrorV1 {
    /// The stable error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Contract => "contract-unsupported",
            Self::Rules => "fixture-rules-invalid",
        }
    }
}

/// The fixture data that says how to judge one client case.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFixtureRulesV1 {
    format: String,
    peer: TranscriptPeerV1,
    request_fields: BTreeMap<String, Vec<String>>,
    drop: BTreeSet<String>,
    label: BTreeSet<String>,
    refused_reads: Vec<RefusedRead>,
    lost_answers: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusedRead {
    operation: String,
    status: u16,
    code: Option<String>,
}

impl ClientFixtureRulesV1 {
    /// Read fixture rules.
    ///
    /// # Errors
    /// Returns [`TranscriptSetupErrorV1::Rules`] when the bytes do not have the format.
    pub fn parse(bytes: &[u8]) -> Result<Self, TranscriptSetupErrorV1> {
        serde_json::from_slice::<Self>(bytes)
            .ok()
            .filter(|rules| rules.format == RULES_FORMAT)
            .ok_or(TranscriptSetupErrorV1::Rules)
    }

    fn expects(&self, operation: &str, status: u16, code: Option<&str>) -> bool {
        self.refused_reads.iter().any(|expected| {
            expected.operation == operation
                && expected.status == status
                && expected.code.as_deref() == code
        })
    }
}

/// The pinned Gateway contract, as far as transcripts are judged against it.
#[derive(Debug)]
pub struct GatewayContractV1 {
    document: Value,
    schemas: BTreeMap<String, Value>,
    operations: Vec<Operation>,
    digest: [u8; 32],
}

#[derive(Debug)]
struct Operation {
    method: String,
    segments: Vec<String>,
    id: String,
    served: bool,
    parameters: Vec<Parameter>,
    body: Option<RequestBody>,
    responses: Vec<Response>,
    basic: bool,
}

#[derive(Debug)]
struct Response {
    status: String,
    media: String,
    schema: Value,
    headers: Vec<Parameter>,
}

#[derive(Debug)]
struct Parameter {
    location: String,
    name: String,
    required: bool,
    schema: Value,
}

#[derive(Debug)]
struct RequestBody {
    required: bool,
    schema: Value,
}

impl GatewayContractV1 {
    /// Read the `OpenAPI` description of the Gateway.
    ///
    /// # Errors
    /// Returns [`TranscriptSetupErrorV1::Contract`] when the description is unreadable, or a
    /// schema of a served operation uses a keyword or pattern the checker lacks.
    pub fn parse(bytes: &[u8]) -> Result<Self, TranscriptSetupErrorV1> {
        Self::read(bytes).ok_or(TranscriptSetupErrorV1::Contract)
    }

    /// The BLAKE3 digest of the contract bytes.
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let document: Value = serde_json::from_slice(bytes).ok()?;
        let schemas = document
            .pointer("/components/schemas")?
            .as_object()?
            .values()
            .filter_map(named_schema)
            .collect();
        let mut contract = Self {
            schemas,
            operations: Vec::new(),
            digest: *blake3::hash(bytes).as_bytes(),
            document,
        };
        contract.operations = contract.read_operations()?;
        contract.all_supported().then_some(contract)
    }

    fn read_operations(&self) -> Option<Vec<Operation>> {
        let mut operations = Vec::new();
        for (path, item) in self.document.get("paths")?.as_object()? {
            for (method, operation) in item.as_object()? {
                operations.push(self.read_operation(path, method, operation)?);
            }
        }
        Some(operations)
    }

    fn read_operation(&self, path: &str, method: &str, operation: &Value) -> Option<Operation> {
        let parameters = operation
            .get("parameters")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|parameter| self.read_parameter(parameter))
            .collect::<Option<_>>()?;
        let body = match operation.get("requestBody") {
            Some(body) => Some(RequestBody {
                required: body.get("required") == Some(&Value::Bool(true)),
                schema: operation.pointer(BODY_SCHEMA)?.clone(),
            }),
            None => None,
        };
        let served = operation.get("x-pigloros-status") == Some(&json!("served"));
        let responses = operation
            .get("responses")
            .and_then(Value::as_object)
            .filter(|_| served)
            .into_iter()
            .flatten()
            .map(|(status, response)| self.read_response(status, response))
            .collect::<Option<_>>()?;
        Some(Operation {
            method: method.to_ascii_uppercase(),
            segments: path.split('/').map(str::to_owned).collect(),
            id: operation.get("operationId")?.as_str()?.to_owned(),
            served,
            parameters,
            body,
            responses,
            basic: operation.pointer("/security/0/ownTracksBasic").is_some(),
        })
    }

    fn read_parameter(&self, parameter: &Value) -> Option<Parameter> {
        let parameter = self.referenced(parameter)?;
        Some(Parameter {
            location: parameter.get("in")?.as_str()?.to_owned(),
            name: parameter.get("name")?.as_str()?.to_owned(),
            required: parameter.get("required") == Some(&Value::Bool(true)),
            schema: parameter.get("schema")?.clone(),
        })
    }

    fn read_response(&self, status: &str, response: &Value) -> Option<Response> {
        let response = self.referenced(response)?;
        let (media, content) = response.get("content")?.as_object()?.iter().next()?;
        let headers = response
            .get("headers")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .map(|(name, header)| self.read_header(name, header))
            .collect::<Option<_>>()?;
        Some(Response {
            status: status.to_owned(),
            media: media.clone(),
            schema: content.get("schema")?.clone(),
            headers,
        })
    }

    fn read_header(&self, name: &str, header: &Value) -> Option<Parameter> {
        let header = self.referenced(header)?;
        Some(Parameter {
            location: "header".to_owned(),
            name: name.to_owned(),
            required: header.get("required") == Some(&Value::Bool(true)),
            schema: header.get("schema")?.clone(),
        })
    }

    /// What `value` refers to, or `value` itself.
    fn referenced<'a>(&'a self, value: &'a Value) -> Option<&'a Value> {
        match value.get("$ref") {
            Some(reference) => self.resolve(reference.as_str()?),
            None => Some(value),
        }
    }

    fn resolve(&self, reference: &str) -> Option<&Value> {
        reference.strip_prefix('#').map_or_else(
            || self.schemas.get(reference),
            |pointer| self.document.pointer(pointer),
        )
    }

    fn all_supported(&self) -> bool {
        let mut seen = BTreeSet::new();
        self.operations
            .iter()
            .filter(|operation| operation.served)
            .all(|operation| {
                operation
                    .schemas()
                    .into_iter()
                    .all(|schema| self.supported(schema, &mut seen))
            })
    }

    fn supported(&self, schema: &Value, seen: &mut BTreeSet<String>) -> bool {
        match schema {
            Value::Bool(_) => true,
            Value::Object(keywords) => self.keywords_supported(keywords, seen),
            _ => false,
        }
    }

    fn keywords_supported(
        &self,
        keywords: &Map<String, Value>,
        seen: &mut BTreeSet<String>,
    ) -> bool {
        let mut all = keywords.iter();
        all.all(|(k, v)| self.keyword_supported(k, v, seen))
    }

    fn keyword_supported(&self, keyword: &str, rule: &Value, seen: &mut BTreeSet<String>) -> bool {
        match keyword {
            "$ref" => rule.as_str().is_some_and(|reference| {
                let known = !seen.insert(reference.to_owned());
                known || self.reference_supported(reference, seen)
            }),
            "pattern" => rule.as_str().and_then(pattern).is_some(),
            "properties" => rule
                .as_object()
                .is_some_and(|members| members.values().all(|schema| self.supported(schema, seen))),
            "items"
            | "additionalProperties"
            | "not"
            | "if"
            | "then"
            | "else"
            | "contains"
            | "propertyNames"
            | "unevaluatedProperties" => self.supported(rule, seen),
            "allOf" | "anyOf" | "oneOf" | "prefixItems" => rule
                .as_array()
                .is_some_and(|all| all.iter().all(|schema| self.supported(schema, seen))),
            "type" | "const" | "enum" | "minimum" | "maximum" | "minLength" | "maxLength"
            | "minItems" | "maxItems" | "minContains" | "minProperties" | "maxProperties"
            | "uniqueItems" | "required" | "default" | "contentMediaType" | "$id"
            | "description" => true,
            _ => false,
        }
    }

    fn reference_supported(&self, reference: &str, seen: &mut BTreeSet<String>) -> bool {
        let target = self.resolve(reference);
        let mut open = vec![reference.to_owned()];
        let ends = target.is_some_and(|schema| self.acyclic(schema, &mut open));
        ends && target.is_some_and(|schema| self.supported(schema, seen))
    }

    /// Whether no reference leads back to an open one without going into the value.
    fn acyclic(&self, schema: &Value, open: &mut Vec<String>) -> bool {
        let single = ["not", "if", "then", "else"]
            .into_iter()
            .filter_map(|keyword| schema.get(keyword));
        let listed = ["allOf", "anyOf", "oneOf"]
            .into_iter()
            .filter_map(|keyword| schema.get(keyword))
            .flat_map(list);
        let mut applied = single.chain(listed);
        applied.all(|each| self.acyclic(each, open)) && self.acyclic_reference(schema, open)
    }

    fn acyclic_reference(&self, schema: &Value, open: &mut Vec<String>) -> bool {
        let reference = schema.get("$ref").and_then(Value::as_str);
        reference.is_none_or(|reference| {
            !open.iter().any(|each| each == reference) && self.target_acyclic(reference, open)
        })
    }

    fn target_acyclic(&self, reference: &str, open: &mut Vec<String>) -> bool {
        let target = self.resolve(reference);
        open.push(reference.to_owned());
        let ends = target.is_none_or(|schema| self.acyclic(schema, open));
        open.pop();
        ends
    }

    fn reference_holds(&self, reference: &Value, value: &Value) -> bool {
        let target = reference.as_str().and_then(|name| self.resolve(name));
        target.is_some_and(|schema| self.valid(schema, value)) && self.label_fits(reference, value)
    }

    fn label_fits(&self, reference: &Value, value: &Value) -> bool {
        let name = reference.as_str().unwrap_or_default();
        !LABEL_SCHEMAS.contains(&name)
            || value
                .as_str()
                .is_none_or(|text| self.within_limit("label_bytes", text.len()))
    }

    /// Whether `bytes` is within the named limit, when the contract states one.
    fn within_limit(&self, name: &str, bytes: usize) -> bool {
        let limits = self.document.get("x-pigloros-limits");
        let stated = limits.and_then(|limits| limits.get(name));
        let most = stated.and_then(|limit| limit.get("value")?.as_u64());
        most.is_none_or(|most| bytes as u64 <= most)
    }

    fn valid(&self, schema: &Value, value: &Value) -> bool {
        match schema {
            Value::Object(keywords) => keywords
                .iter()
                .all(|(keyword, rule)| self.holds(schema, keyword, rule, value)),
            other => other == &Value::Bool(true),
        }
    }

    fn holds(&self, schema: &Value, keyword: &str, rule: &Value, value: &Value) -> bool {
        match keyword {
            "$ref" => self.reference_holds(rule, value),
            "not" => !self.valid(rule, value),
            "allOf" => list(rule).iter().all(|each| self.valid(each, value)),
            "anyOf" => self.matching(rule, value) > 0,
            "oneOf" => self.matching(rule, value) == 1,
            "if" => self.branch_holds(schema, rule, value),
            "properties"
            | "additionalProperties"
            | "required"
            | "propertyNames"
            | "minProperties"
            | "maxProperties" => value
                .as_object()
                .is_none_or(|members| self.object_holds(schema, keyword, rule, members)),
            "unevaluatedProperties" => self.unevaluated_hold(schema, rule, value),
            "items" | "prefixItems" | "minItems" | "maxItems" | "uniqueItems" | "contains" => value
                .as_array()
                .is_none_or(|elements| self.array_holds(schema, keyword, rule, elements)),
            _ => scalar_holds(keyword, rule, value),
        }
    }

    fn matching(&self, schemas: &Value, value: &Value) -> usize {
        let all = list(schemas).iter();
        all.filter(|schema| self.valid(schema, value)).count()
    }

    fn branch_holds(&self, schema: &Value, condition: &Value, value: &Value) -> bool {
        let taken = if self.valid(condition, value) {
            "then"
        } else {
            "else"
        };
        let branch = schema.get(taken);
        branch.is_none_or(|branch| self.valid(branch, value))
    }

    /// Whether each member that no other keyword of `schema` evaluates passes `rule`.
    fn unevaluated_hold(&self, schema: &Value, rule: &Value, value: &Value) -> bool {
        value.as_object().is_none_or(|members| {
            members.iter().all(|(name, member)| {
                self.evaluates(schema, value, name) || self.valid(rule, member)
            })
        })
    }

    fn evaluates(&self, schema: &Value, value: &Value, name: &str) -> bool {
        let named = schema.get("properties").and_then(|named| named.get(name));
        named.is_some()
            || schema.get("additionalProperties").is_some()
            || self
                .applied(schema, value)
                .into_iter()
                .any(|each| self.evaluates(each, value, name))
    }

    /// The subschemas of `schema` that apply to `value` and hold for it.
    fn applied<'a>(&'a self, schema: &'a Value, value: &Value) -> Vec<&'a Value> {
        let referenced = schema
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|reference| self.resolve(reference));
        let all = schema.get("allOf").map(list).unwrap_or_default();
        let some = ["anyOf", "oneOf"]
            .into_iter()
            .filter_map(|keyword| schema.get(keyword))
            .flat_map(list)
            .filter(|branch| self.valid(branch, value));
        let mut applied: Vec<&Value> = referenced.into_iter().chain(all).chain(some).collect();
        if let Some(condition) = schema.get("if") {
            if self.valid(condition, value) {
                applied.push(condition);
                applied.extend(schema.get("then"));
            } else {
                applied.extend(schema.get("else"));
            }
        }
        applied
    }

    fn object_holds(
        &self,
        schema: &Value,
        keyword: &str,
        rule: &Value,
        members: &Map<String, Value>,
    ) -> bool {
        match keyword {
            "required" => rule.as_array().is_some_and(|names| {
                names
                    .iter()
                    .all(|name| name.as_str().is_some_and(|name| members.contains_key(name)))
            }),
            "properties" => members.iter().all(|(name, member)| {
                rule.get(name)
                    .is_none_or(|schema| self.valid(schema, member))
            }),
            "propertyNames" => members
                .keys()
                .all(|name| self.valid(rule, &Value::from(name.as_str()))),
            "minProperties" => bounded(members.len(), rule, Ordering::Greater),
            "maxProperties" => bounded(members.len(), rule, Ordering::Less),
            _ => members.iter().all(|(name, member)| {
                schema
                    .get("properties")
                    .and_then(|named| named.get(name))
                    .is_some()
                    || self.valid(rule, member)
            }),
        }
    }

    fn array_holds(&self, schema: &Value, keyword: &str, rule: &Value, elements: &[Value]) -> bool {
        match keyword {
            "minItems" => bounded(elements.len(), rule, Ordering::Greater),
            "maxItems" => bounded(elements.len(), rule, Ordering::Less),
            "contains" => {
                let least = schema.get("minContains").and_then(Value::as_u64);
                let found = elements.iter().filter(|each| self.valid(rule, each));
                found.count() as u64 >= least.unwrap_or(1)
            }
            "uniqueItems" => {
                rule != &Value::Bool(true)
                    || elements
                        .iter()
                        .enumerate()
                        .all(|(index, element)| !includes(&elements[..index], element))
            }
            "prefixItems" => rule.as_array().is_some_and(|schemas| {
                schemas
                    .iter()
                    .zip(elements)
                    .all(|(schema, element)| self.valid(schema, element))
            }),
            _ => {
                let prefix = schema.get("prefixItems").and_then(Value::as_array);
                elements
                    .iter()
                    .skip(prefix.map_or(0, Vec::len))
                    .all(|element| self.valid(rule, element))
            }
        }
    }

    fn operation(&self, method: &str, path: &str) -> Option<(&Operation, Bound)> {
        let segments: Vec<&str> = path.split('/').collect();
        self.operations
            .iter()
            .filter(|operation| operation.served && operation.method == method)
            .find_map(|operation| Some((operation, operation.bind(&segments)?)))
    }

    /// Judge one request against the contract.
    fn judge(&self, request: &Recorded) -> Result<Judged<'_>, TranscriptRuleV1> {
        let (path, query) = split_target(&request.target);
        let route = self.operation(&request.method, path);
        let (operation, raw) = route.ok_or(TranscriptRuleV1::OperationNotServed)?;
        let bound = decoded(raw).ok_or(TranscriptRuleV1::InvalidRequest)?;
        let mut query = query_pairs(query).ok_or(TranscriptRuleV1::InvalidRequest)?;
        let body = serde_json::from_slice::<Value>(&request.body).ok();
        let valid = single_valued(&request.headers)
            && self.parameters_valid(operation, request, &bound, &query)
            && self.body_valid(operation, request, body.as_ref());
        if !valid {
            return Err(TranscriptRuleV1::InvalidRequest);
        }
        let header = |name: &str| request.header(name).map(str::to_owned);
        let declares_key = operation.declares("header", "Idempotency-Key");
        let key = header("idempotency-key");
        let resource: Vec<String> = bound.into_iter().map(|(_, value)| value).collect();
        query.sort();
        Ok(Judged {
            operation,
            retry_key: key.clone().filter(|_| declares_key),
            key,
            actor: header("x-piglor-actor-entity"),
            target: format!("{:?}", (&operation.id, &resource, &query)),
            resource,
            query,
            body,
        })
    }

    fn parameters_valid(
        &self,
        operation: &Operation,
        request: &Recorded,
        bound: &[(String, String)],
        query: &[(String, String)],
    ) -> bool {
        let declared = query.iter().enumerate().all(|(index, (name, _))| {
            operation.declares("query", name)
                && query[..index].iter().all(|(other, _)| other != name)
        });
        let mut parameters = operation.parameters.iter();
        declared && parameters.all(|each| self.occurs(each, request, bound, query))
    }

    /// Whether the request carries one declared parameter as its schema asks.
    fn occurs(
        &self,
        parameter: &Parameter,
        request: &Recorded,
        bound: &[(String, String)],
        query: &[(String, String)],
    ) -> bool {
        let values: Vec<&str> = match parameter.location.as_str() {
            "path" => values_of(bound, &parameter.name),
            "query" => values_of(query, &parameter.name),
            _ => headers_named(&request.headers, &parameter.name).collect(),
        };
        self.carries(parameter, &values)
    }

    fn carries(&self, parameter: &Parameter, values: &[&str]) -> bool {
        match values {
            [] => !parameter.required,
            [value] => self.parameter_valid(&parameter.schema, value),
            _ => false,
        }
    }

    fn parameter_valid(&self, schema: &Value, text: &str) -> bool {
        let target = schema
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|reference| self.resolve(reference))
            .unwrap_or(schema);
        let value = if target.get("type") == Some(&json!("integer")) {
            integer_value(text)
        } else {
            Some(Value::from(text))
        };
        value.is_some_and(|value| self.valid(schema, &value))
    }

    fn body_valid(&self, operation: &Operation, request: &Recorded, body: Option<&Value>) -> bool {
        let authorized = !operation.basic
            || request
                .header("authorization")
                .is_some_and(|value| value.starts_with("Basic "));
        let fits = match &operation.body {
            None => request.body.is_empty(),
            Some(expected) if request.body.is_empty() => !expected.required,
            Some(expected) => {
                let media = request.header("content-type").unwrap_or_default();
                let media = media.split(';').next().unwrap_or_default().trim();
                media.eq_ignore_ascii_case("application/json")
                    && body.is_some_and(|body| self.valid(&expected.schema, body))
            }
        };
        let sized = self.within_limit("request_body_bytes", request.body.len());
        authorized && fits && sized && self.payload_fits(operation, body)
    }

    /// Whether the Event payload an Action request names is within its limit.
    fn payload_fits(&self, operation: &Operation, body: Option<&Value>) -> bool {
        let payload = body
            .and_then(|body| body.get("payload"))
            .filter(|_| operation.id == "submitAction");
        let bytes = payload.map_or(0, |payload| client_outcome_bytes_v1(payload).len());
        self.within_limit("event_payload_bytes", bytes)
    }

    /// A stand-in's answer must be one that its operation declares.
    fn check_answer(
        &self,
        peer: TranscriptPeerV1,
        operation: &Operation,
        answer: Option<&RecordedAnswer>,
    ) -> Result<(), TranscriptRuleV1> {
        let checked = answer.filter(|_| peer == TranscriptPeerV1::StandIn);
        let valid = checked.is_none_or(|answer| self.answer_valid(operation, answer));
        valid.then_some(()).ok_or(TranscriptRuleV1::InvalidAnswer)
    }

    fn answer_valid(&self, operation: &Operation, answer: &RecordedAnswer) -> bool {
        let code = answer.status.to_string();
        let error = answer.status >= 400;
        let problem = operation.declared("default").filter(|_| error);
        let response = operation.declared(&code).or(problem);
        response.is_some_and(|response| self.response_holds(response, answer))
    }

    fn response_holds(&self, response: &Response, answer: &RecordedAnswer) -> bool {
        let mut media = headers_named(&answer.headers, "content-type");
        let media = media.next().unwrap_or_default();
        let media = media.split(';').next().unwrap_or_default().trim();
        let headers = response.headers.iter().all(|header| {
            let values: Vec<&str> = headers_named(&answer.headers, &header.name).collect();
            self.carries(header, &values)
        });
        single_valued(&answer.headers)
            && media.eq_ignore_ascii_case(&response.media)
            && headers
            && self.content_valid(response, &answer.body)
    }

    fn content_valid(&self, response: &Response, body: &[u8]) -> bool {
        response.media == "application/cbor"
            || serde_json::from_slice::<Value>(body)
                .is_ok_and(|body| self.valid(&response.schema, &body))
    }
}

/// The path parameters of a request, by name.
type Bound = Vec<(String, String)>;

fn values_of<'a>(pairs: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    pairs
        .iter()
        .filter(|(each, _)| each == name)
        .map(|(_, value)| value.as_str())
        .collect()
}

impl Operation {
    fn declares(&self, location: &str, name: &str) -> bool {
        let mut parameters = self.parameters.iter();
        parameters.any(|each| each.location == location && each.name == name)
    }

    fn declared(&self, status: &str) -> Option<&Response> {
        let mut responses = self.responses.iter();
        responses.find(|each| each.status == status)
    }

    /// Every schema that a request or an answer of this operation is judged by.
    fn schemas(&self) -> Vec<&Value> {
        let answers = self.responses.iter().flat_map(|response| {
            let headers = response.headers.iter().map(|header| &header.schema);
            headers.chain([&response.schema])
        });
        self.parameters
            .iter()
            .map(|parameter| &parameter.schema)
            .chain(self.body.iter().map(|body| &body.schema))
            .chain(answers)
            .collect()
    }

    /// The path parameters, when `segments` has the shape of this operation's path.
    fn bind(&self, segments: &[&str]) -> Option<Bound> {
        if segments.len() != self.segments.len() {
            return None;
        }
        let mut bound = Vec::new();
        for (expected, segment) in self.segments.iter().zip(segments) {
            match expected
                .strip_prefix('{')
                .and_then(|name| name.strip_suffix('}'))
            {
                Some(name) if !segment.is_empty() => {
                    bound.push((name.to_owned(), (*segment).to_owned()));
                }
                _ if expected == segment => {}
                _ => return None,
            }
        }
        Some(bound)
    }
}

/// A component schema under its `$id`.
fn named_schema(schema: &Value) -> Option<(String, Value)> {
    let id = schema.get("$id")?.as_str()?;
    Some((id.to_owned(), schema.clone()))
}

/// The path parameters with their percent escapes resolved.
fn decoded(raw: Bound) -> Option<Bound> {
    raw.into_iter()
        .map(|(name, value)| Some((name, percent_decode(&value)?)))
        .collect()
}

fn single_valued(headers: &[(String, String)]) -> bool {
    SINGLE_HEADERS
        .iter()
        .all(|name| headers_named(headers, name).nth(1).is_none())
}

/// Equality as JSON Schema has it, where `1` and `1.0` are one number.
fn same(left: &Value, right: &Value) -> bool {
    match (left, right) {
        (Value::Number(left), Value::Number(right)) => same_number(left, right),
        (Value::Array(left), Value::Array(right)) => {
            left.len() == right.len() && left.iter().zip(right).all(|(l, r)| same(l, r))
        }
        (Value::Object(left), Value::Object(right)) => {
            left.len() == right.len() && left.iter().all(|(name, l)| member_is(right, name, l))
        }
        _ => left == right,
    }
}

fn member_is(object: &Map<String, Value>, name: &str, value: &Value) -> bool {
    object.get(name).is_some_and(|member| same(member, value))
}

fn same_number(left: &Number, right: &Number) -> bool {
    let floating = left.is_f64() || right.is_f64();
    left == right || (floating && left.as_f64() == right.as_f64())
}

fn includes(all: &[Value], value: &Value) -> bool {
    all.iter().any(|each| same(each, value))
}

/// The number a parameter of type `integer` states; no plus sign.
fn integer_value(text: &str) -> Option<Value> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let parsed = text.parse::<i64>().ok().filter(|_| number(digits));
    parsed.map(Value::from)
}

fn whole(number: &Number) -> bool {
    let exact = |float: f64| float.fract() == 0.0 && float.abs() < EXACT_FLOATS;
    number.is_i64() || number.is_u64() || number.as_f64().is_some_and(exact)
}

/// The elements of a list, none for anything else.
fn list(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn scalar_holds(keyword: &str, rule: &Value, value: &Value) -> bool {
    match keyword {
        "type" => type_holds(rule, value),
        "const" => same(rule, value),
        "enum" => includes(list(rule), value),
        "minimum" => value
            .as_f64()
            .is_none_or(|number| rule.as_f64().is_some_and(|least| number >= least)),
        "maximum" => value
            .as_f64()
            .is_none_or(|number| rule.as_f64().is_some_and(|most| number <= most)),
        "minLength" => within_length(value, rule, Ordering::Greater),
        "maxLength" => within_length(value, rule, Ordering::Less),
        "pattern" => matches_pattern(value, rule),
        // The remaining keywords only describe.
        _ => true,
    }
}

/// Whether `value` has the type, or one of the types, that `rule` names.
fn type_holds(rule: &Value, value: &Value) -> bool {
    if rule.is_array() {
        list(rule).iter().any(|name| has_type(name, value))
    } else {
        has_type(rule, value)
    }
}

fn within_length(value: &Value, bound: &Value, allowed: Ordering) -> bool {
    let length = value.as_str().map(|text| text.chars().count());
    length.is_none_or(|length| bounded(length, bound, allowed))
}

fn matches_pattern(value: &Value, source: &Value) -> bool {
    let matcher = source.as_str().and_then(pattern);
    value
        .as_str()
        .is_none_or(|text| matcher.is_some_and(|matches| matches(text)))
}

/// Whether `count` equals the bound or lies on its `allowed` side.
fn bounded(count: usize, bound: &Value, allowed: Ordering) -> bool {
    bound.as_u64().is_some_and(|bound| {
        let order = (count as u64).cmp(&bound);
        order == Ordering::Equal || order == allowed
    })
}

fn has_type(name: &Value, value: &Value) -> bool {
    match name.as_str() {
        Some("object") => value.is_object(),
        Some("array") => value.is_array(),
        Some("string") => value.is_string(),
        Some("number") => value.is_number(),
        Some("integer") => value.as_number().is_some_and(whole),
        Some("boolean") => value.is_boolean(),
        Some("null") => value.is_null(),
        _ => false,
    }
}

type Matcher = fn(&str) -> bool;

/// The matcher of one pattern of the contract.
fn pattern(source: &str) -> Option<Matcher> {
    let matcher: Matcher = match source {
        r"^[a-z][a-z0-9_.-]*$" => |text| starts_lower(text, b"_.-"),
        r"^[a-z][a-z0-9_.:-]*$" => |text| starts_lower(text, b"_.:-"),
        r"^[!-~]+$" => visible_ascii,
        r"^[0-7][0-9A-HJKMNP-TV-Z]{25}$" => ulid,
        r"^v1\.[0-9a-f]{64}\.[0-7][0-9A-HJKMNP-TV-Z]{25}\.[1-9][0-9]*$" => event_cursor,
        r"^[^\u0000-\u001f\u007f-\u009f]+$" => {
            |text| !text.is_empty() && !text.chars().any(char::is_control)
        }
        r"^[^\u0000-\u001f\u007f]+$" => {
            |text| !text.is_empty() && !text.chars().any(|each| each.is_ascii_control())
        }
        r"^gateway-mode-" => |text| text.starts_with("gateway-mode-"),
        r"^[a-z][a-z0-9]*(-[a-z0-9]+)*-v[1-9][0-9]*$" => versioned_slug,
        r"^[0-9]+\.[0-9]+\.[0-9]+$" => semantic_version,
        r"^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$" => plain_version,
        r"^[a-z][a-z0-9]*(-[a-z0-9]+)*$" => slug,
        r"^[a-z][a-z0-9-]*$" => |text| starts_lower(text, b"-"),
        r"^[a-z][a-z0-9-]{0,47}$" => |text| text.len() <= 48 && starts_lower(text, b"-"),
        r"^[a-z][a-z_]{0,31}$" => short_word,
        r"^gateway-mode-[a-z0-9]+(-[a-z0-9]+)*-v[1-9][0-9]*$" => mode_name,
        r"^urn:pigloros:gateway:v1:schema:[a-z0-9-]+$" => schema_urn,
        r"^urn:pigloros:gateway:v1:problem:[a-z-]+$" => problem_urn,
        r"^/" => |text| text.starts_with('/'),
        r"^/v1/" => |text| text.starts_with("/v1/"),
        _ => return hex_pattern(source),
    };
    Some(matcher)
}

/// The matcher of one hexadecimal pattern of the contract.
fn hex_pattern(source: &str) -> Option<Matcher> {
    let matcher: Matcher = match source {
        r"^[0-9a-f]{64}$" => digest_hex,
        r"^[0-9a-f]{128}$" => |text| text.len() == 128 && all_hex(text),
        r"^(?!0{32})[0-9a-f]{32}$" => nonzero_hex,
        r"^([0-9a-f]{2})*$" => even_hex,
        _ => return None,
    };
    Some(matcher)
}

const fn lower_or_digit(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit()
}

fn starts_lower(text: &str, punctuation: &[u8]) -> bool {
    let allowed = |byte| lower_or_digit(byte) || punctuation.contains(&byte);
    text.starts_with(|first: char| first.is_ascii_lowercase()) && text.bytes().all(allowed)
}

fn visible_ascii(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_graphic())
}

fn ulid(text: &str) -> bool {
    text.len() == 26
        && text.starts_with(|first: char| ('0'..='7').contains(&first))
        && text.bytes().all(|byte| {
            byte.is_ascii_digit() || (byte.is_ascii_uppercase() && !b"ILOU".contains(&byte))
        })
}

fn digest_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| hex_digit(byte).is_some())
}

fn positive_number(text: &str) -> bool {
    !text.starts_with('0') && number(text)
}

fn number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

fn event_cursor(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    let ["v1", digest, id, sequence] = parts.as_slice() else {
        return false;
    };
    digest_hex(digest) && ulid(id) && positive_number(sequence)
}

fn slug_word(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(lower_or_digit)
}

fn versioned_slug(text: &str) -> bool {
    text.rsplit_once("-v").is_some_and(|(name, version)| {
        positive_number(version)
            && name.starts_with(|first: char| first.is_ascii_lowercase())
            && name.split('-').all(slug_word)
    })
}

fn semantic_version(text: &str) -> bool {
    text.split('.').count() == 3 && text.split('.').all(number)
}

/// A version whose parts have at most nine digits and no leading zero.
fn plain_version(text: &str) -> bool {
    let plain = |part: &str| part == "0" || (part.len() <= 9 && positive_number(part));
    text.split('.').count() == 3 && text.split('.').all(plain)
}

fn all_hex(text: &str) -> bool {
    text.bytes().all(|byte| hex_digit(byte).is_some())
}

fn nonzero_hex(text: &str) -> bool {
    text.len() == 32 && all_hex(text) && text.bytes().any(|byte| byte != b'0')
}

fn even_hex(text: &str) -> bool {
    text.len().is_multiple_of(2) && all_hex(text)
}

fn slug(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_lowercase()) && text.split('-').all(slug_word)
}

fn short_word(text: &str) -> bool {
    let allowed = |byte: u8| byte.is_ascii_lowercase() || byte == b'_';
    text.len() <= 32
        && text.starts_with(|first: char| first.is_ascii_lowercase())
        && text.bytes().all(allowed)
}

fn mode_name(text: &str) -> bool {
    let rest = text.strip_prefix("gateway-mode-");
    let parts = rest.and_then(|rest| rest.rsplit_once("-v"));
    parts.is_some_and(versioned_name)
}

fn versioned_name((name, version): (&str, &str)) -> bool {
    positive_number(version) && name.split('-').all(slug_word)
}

/// Whether there is a text, not empty, of allowed bytes only.
fn made_of(text: Option<&str>, allowed: fn(u8) -> bool) -> bool {
    let text = text.unwrap_or_default();
    !text.is_empty() && text.bytes().all(allowed)
}

fn schema_urn(text: &str) -> bool {
    let name = text.strip_prefix("urn:pigloros:gateway:v1:schema:");
    made_of(name, |byte| lower_or_digit(byte) || byte == b'-')
}

fn problem_urn(text: &str) -> bool {
    let name = text.strip_prefix("urn:pigloros:gateway:v1:problem:");
    made_of(name, |byte| byte.is_ascii_lowercase() || byte == b'-')
}

/// The value of a lower-case hex digit.
const fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    let pairs = text.as_bytes().chunks(2);
    pairs
        .map(|pair| match pair {
            [high, low] => Some(hex_digit(*high)? * 16 + hex_digit(*low)?),
            _ => None,
        })
        .collect()
}

fn percent_decode(text: &str) -> Option<String> {
    let mut bytes = text.bytes();
    let mut decoded = Vec::new();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let high = hex_digit(bytes.next()?.to_ascii_lowercase())?;
            high * 16 + hex_digit(bytes.next()?.to_ascii_lowercase())?
        } else {
            byte
        });
    }
    String::from_utf8(decoded).ok()
}

fn split_target(target: &str) -> (&str, &str) {
    target.split_once('?').unwrap_or((target, ""))
}

fn query_pairs(query: &str) -> Option<Vec<(String, String)>> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = value.replace('+', " ");
            Some((percent_decode(name)?, percent_decode(&value)?))
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transcript {
    format: String,
    peer: TranscriptPeerV1,
    truncated: bool,
    exchanges: Vec<Exchange>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    n: u64,
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
    answer: Option<Answer>,
    dropped: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

/// One exchange with its bodies decoded.
struct Recorded {
    n: u64,
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    answer: Option<RecordedAnswer>,
    dropped: bool,
}

struct RecordedAnswer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Recorded {
    fn header<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        headers_named(&self.headers, name).next()
    }
}

/// The values of every header called `name`.
fn headers_named<'a>(
    headers: &'a [(String, String)],
    name: &'a str,
) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(each, _)| each.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

const fn unavailable(reason: TranscriptUnavailableV1) -> TranscriptRejectionV1 {
    TranscriptRejectionV1::Unavailable(reason)
}

fn within(holds: bool) -> Result<(), TranscriptRejectionV1> {
    let over = unavailable(TranscriptUnavailableV1::OverLimit);
    holds.then_some(()).ok_or(over)
}

fn headers_within(headers: &[(String, String)]) -> bool {
    headers.len() <= MAX_HEADERS
        && headers.iter().all(|(name, value)| {
            name.len() <= MAX_HEADER_NAME_BYTES && value.len() <= MAX_HEADER_VALUE_BYTES
        })
}

fn body_bytes(text: &str) -> Result<Vec<u8>, TranscriptRejectionV1> {
    within(text.len() <= MAX_BODY_BYTES * 2)?;
    let unreadable = unavailable(TranscriptUnavailableV1::Unreadable);
    hex_bytes(text).ok_or(unreadable)
}

fn decode_exchange(exchange: Exchange) -> Result<Recorded, TranscriptRejectionV1> {
    let short = exchange.target.len() <= MAX_TARGET_BYTES;
    within(short && headers_within(&exchange.headers))?;
    let answer = match exchange.answer {
        Some(answer) => {
            within(headers_within(&answer.headers))?;
            Some(RecordedAnswer {
                status: answer.status,
                body: body_bytes(&answer.body)?,
                headers: answer.headers,
            })
        }
        None => None,
    };
    Ok(Recorded {
        n: exchange.n,
        method: exchange.method,
        target: exchange.target,
        headers: exchange.headers,
        body: body_bytes(&exchange.body)?,
        answer,
        dropped: exchange.dropped,
    })
}

/// Whether the numbering has no gap and at most one answer, a missing one, is dropped.
fn well_formed(exchanges: &[Exchange]) -> bool {
    let numbered = (1..).zip(exchanges).all(|(n, exchange)| exchange.n == n);
    let dropped: Vec<&Exchange> = exchanges.iter().filter(|each| each.dropped).collect();
    numbered && dropped.len() <= 1 && dropped.iter().all(|each| each.answer.is_none())
}

fn read_transcript(
    bytes: &[u8],
) -> Result<(TranscriptPeerV1, Vec<Recorded>), TranscriptRejectionV1> {
    within(bytes.len() <= MAX_TRANSCRIPT_BYTES)?;
    let transcript: Transcript = serde_json::from_slice(bytes).map_err(|error| {
        unavailable(if error.is_eof() {
            TranscriptUnavailableV1::Truncated
        } else {
            TranscriptUnavailableV1::Unreadable
        })
    })?;
    if transcript.format != TRANSCRIPT_FORMAT || !well_formed(&transcript.exchanges) {
        return Err(unavailable(TranscriptUnavailableV1::Unreadable));
    }
    if transcript.truncated {
        return Err(unavailable(TranscriptUnavailableV1::Truncated));
    }
    within(transcript.exchanges.len() <= MAX_EXCHANGES)?;
    let exchanges = transcript.exchanges.into_iter().map(decode_exchange);
    Ok((transcript.peer, exchanges.collect::<Result<_, _>>()?))
}

/// A request that is valid under the contract.
struct Judged<'a> {
    operation: &'a Operation,
    key: Option<String>,
    /// The key, when the operation takes one.
    retry_key: Option<String>,
    actor: Option<String>,
    query: Vec<(String, String)>,
    body: Option<Value>,
    /// The decoded path parameters.
    resource: Vec<String>,
    /// The target as compared between requests.
    target: String,
}

/// Method, target, actor and body.
type Identity = (String, String, Option<String>, Vec<u8>);

struct Item {
    operation: String,
    fields: Vec<(String, Value)>,
    settled: Option<(u16, Option<String>)>,
    answer: Vec<u8>,
}

struct Event {
    sequence: u64,
    kind: String,
    payload_hex: String,
    payload: Option<Value>,
}

/// What the exchanges so far have established.
#[derive(Default)]
struct Run {
    keys: BTreeMap<String, Identity>,
    unsettled: BTreeMap<Identity, Option<String>>,
    unsupported: BTreeSet<(String, String, Vec<u8>)>,
    cursors: BTreeSet<String>,
    retries: BTreeMap<(Identity, String), usize>,
    items: Vec<Item>,
    events: BTreeMap<String, Event>,
    claims: BTreeMap<(String, Vec<String>), (String, Option<String>)>,
    refused: BTreeSet<Refusal>,
    waiting: Vec<WaitingRead>,
}

/// Operation, status and problem code of a refused read.
type Refusal = (String, u16, Option<String>);

/// A transiently failed read that no later one has made good yet.
struct WaitingRead {
    request: Identity,
    exchange: u64,
    /// `None` when no answer came.
    refusal: Option<Refusal>,
}

fn refusal(judged: &Judged<'_>, answered: &Answered) -> Refusal {
    let code = answered.code().map(str::to_owned);
    (judged.operation.id.clone(), answered.status, code)
}

/// What an answer says about its request.
struct Answered {
    status: u16,
    body: Option<Value>,
}

impl Answered {
    fn code(&self) -> Option<&str> {
        self.body.as_ref()?.get("code")?.as_str()
    }

    fn settles(&self) -> bool {
        let retryable = self.body.as_ref().and_then(|body| body.get("retryable"));
        !matches!(self.status, 500 | 503 | 504) && retryable != Some(&Value::Bool(true))
    }

    const fn succeeded(&self) -> bool {
        self.status >= 200 && self.status < 300
    }
}

/// The body as compared between attempts: its JSON value when it is one.
fn comparable(request: &Recorded, judged: &Judged<'_>) -> Vec<u8> {
    judged.body.as_ref().map_or_else(
        || request.body.clone(),
        |body| body.to_string().into_bytes(),
    )
}

impl Run {
    fn apply(
        &mut self,
        rules: &ClientFixtureRulesV1,
        request: &Recorded,
        judged: &Judged<'_>,
    ) -> Result<(), TranscriptRuleV1> {
        let identity = (
            request.method.clone(),
            judged.target.clone(),
            judged.actor.clone(),
            comparable(request, judged),
        );
        self.check_sending(request, judged, &identity)?;
        let answered = request.answer.as_ref().map(|answer| Answered {
            status: answer.status,
            body: serde_json::from_slice(&answer.body).ok(),
        });
        self.remember(judged, &identity, answered.as_ref());
        if request.method == "GET" {
            self.read(rules, request, judged, &identity, answered.as_ref())?;
        } else {
            self.change(rules, request, judged, &identity, answered.as_ref());
        }
        match &answered {
            Some(answered) if answered.succeeded() => self.observe(judged, answered),
            _ => Ok(()),
        }
    }

    /// The rules on sending a request at all.
    fn check_sending(
        &mut self,
        request: &Recorded,
        judged: &Judged<'_>,
        identity: &Identity,
    ) -> Result<(), TranscriptRuleV1> {
        if let Some(key) = &judged.key {
            let exact = (
                identity.0.clone(),
                identity.1.clone(),
                identity.2.clone(),
                request.body.clone(),
            );
            let first = self.keys.entry(key.clone());
            if *first.or_insert_with(|| exact.clone()) != exact {
                return Err(TranscriptRuleV1::KeyReused);
            }
        }
        if let Some(pending) = self.unsettled.get(identity) {
            if pending.is_none() || *pending != judged.retry_key {
                return Err(TranscriptRuleV1::UnsettledResent);
            }
        }
        let sent = (identity.0.clone(), identity.1.clone(), identity.3.clone());
        if self.unsupported.contains(&sent) {
            return Err(TranscriptRuleV1::UnsupportedVersionResent);
        }
        let known = judged.query.iter().all(|(name, value)| {
            !matches!(name.as_str(), "cursor" | "knowledge_cursor") || self.cursors.contains(value)
        });
        known.then_some(()).ok_or(TranscriptRuleV1::UnknownCursor)
    }

    fn remember(&mut self, judged: &Judged<'_>, identity: &Identity, answered: Option<&Answered>) {
        if identity.0 == "GET" || answered.is_some_and(Answered::settles) {
            self.unsettled.remove(identity);
        } else {
            let key = judged.retry_key.clone();
            self.unsettled.insert(identity.clone(), key);
        }
        if answered.and_then(Answered::code) == Some("unsupported-version") {
            let sent = (identity.0.clone(), identity.1.clone(), identity.3.clone());
            self.unsupported.insert(sent);
        }
    }

    fn read(
        &mut self,
        rules: &ClientFixtureRulesV1,
        request: &Recorded,
        judged: &Judged<'_>,
        identity: &Identity,
        answered: Option<&Answered>,
    ) -> Result<(), TranscriptRuleV1> {
        match answered {
            Some(answered) if answered.succeeded() => {
                self.waiting.retain(|read| read.request != *identity);
                self.claim(judged, answered);
                Ok(())
            }
            Some(answered) if answered.settles() => self.refuse(rules, refusal(judged, answered)),
            _ => {
                self.waiting.push(WaitingRead {
                    request: identity.clone(),
                    exchange: request.n,
                    refusal: answered.map(|answered| refusal(judged, answered)),
                });
                Ok(())
            }
        }
    }

    /// Keep a refused read that the case expects.
    fn refuse(
        &mut self,
        rules: &ClientFixtureRulesV1,
        refusal: Refusal,
    ) -> Result<(), TranscriptRuleV1> {
        let (operation, status, code) = &refusal;
        if !rules.expects(operation, *status, code.as_deref()) {
            return Err(TranscriptRuleV1::FailedRead);
        }
        self.refused.insert(refusal);
        Ok(())
    }

    /// Judge the reads that nothing made good.
    fn finish(&mut self, rules: &ClientFixtureRulesV1) -> Result<(), TranscriptRejectionV1> {
        for read in std::mem::take(&mut self.waiting) {
            let expected = read.refusal.ok_or(TranscriptRuleV1::FailedRead);
            expected
                .and_then(|refusal| self.refuse(rules, refusal))
                .map_err(|rule| TranscriptRejectionV1::Fail {
                    rule,
                    exchange: read.exchange,
                })?;
        }
        Ok(())
    }

    fn claim(&mut self, judged: &Judged<'_>, answered: &Answered) {
        let body = answered.body.as_ref();
        if let Some(state) = member_text(body, "state") {
            let replay_claim = member_text(body, "replay_claim");
            let read = (judged.operation.id.clone(), judged.resource.clone());
            self.claims.insert(read, (state, replay_claim));
        }
    }

    fn change(
        &mut self,
        rules: &ClientFixtureRulesV1,
        request: &Recorded,
        judged: &Judged<'_>,
        identity: &Identity,
        answered: Option<&Answered>,
    ) {
        let retry = judged
            .retry_key
            .as_ref()
            .map(|key| (identity.clone(), key.clone()));
        let known = retry.as_ref().and_then(|retry| self.retries.get(retry));
        let index = known.copied().unwrap_or(self.items.len());
        if index == self.items.len() {
            let operation = judged.operation.id.clone();
            let listed = rules.request_fields.get(&operation).into_iter().flatten();
            let fields = listed
                .filter_map(|pointer| {
                    let value = judged.body.as_ref()?.pointer(pointer)?;
                    Some((pointer.clone(), value.clone()))
                })
                .collect();
            self.items.push(Item {
                operation,
                fields,
                settled: None,
                answer: Vec::new(),
            });
            if let Some(retry) = retry {
                self.retries.insert(retry, index);
            }
        }
        if let Some(answered) = answered.filter(|answered| answered.settles()) {
            let item = &mut self.items[index];
            if item.settled.is_none() {
                item.settled = Some((answered.status, answered.code().map(str::to_owned)));
                item.answer = request
                    .answer
                    .iter()
                    .flat_map(|answer| answer.body.clone())
                    .collect();
            }
        }
    }

    /// Keep the cursors and Events a successful answer gives.
    fn observe(
        &mut self,
        judged: &Judged<'_>,
        answered: &Answered,
    ) -> Result<(), TranscriptRuleV1> {
        let body = answered.body.as_ref();
        for name in ["next_cursor", "knowledge_next_cursor"] {
            if let Some(cursor) = body.and_then(|body| body.get(name)?.as_str()) {
                self.cursors.insert(cursor.to_owned());
            }
        }
        let events: Vec<Option<&Value>> = match judged.operation.id.as_str() {
            "listEvents" => match body.and_then(|body| body.get("events")?.as_array()) {
                Some(events) => events.iter().map(Some).collect(),
                None => return Err(TranscriptRuleV1::InvalidAnswer),
            },
            "submitAction" | "appendSignal" => vec![body],
            _ => Vec::new(),
        };
        events.into_iter().try_for_each(|event| self.event(event))
    }

    fn event(&mut self, view: Option<&Value>) -> Result<(), TranscriptRuleV1> {
        let read = view.and_then(read_event);
        let (id, event) = read.ok_or(TranscriptRuleV1::InvalidAnswer)?;
        let same = self.events.get(&id).is_none_or(|known| {
            known.sequence == event.sequence
                && known.kind == event.kind
                && known.payload_hex == event.payload_hex
                && known.payload == event.payload
        });
        if !same {
            return Err(TranscriptRuleV1::ConflictingEvent);
        }
        self.events.insert(id, event);
        Ok(())
    }
}

fn member_text(object: Option<&Value>, name: &str) -> Option<String> {
    object?.get(name)?.as_str().map(str::to_owned)
}

fn read_event(view: &Value) -> Option<(String, Event)> {
    let event = Event {
        sequence: view.get("seq")?.as_u64()?,
        kind: member_text(Some(view), "event_type")?,
        payload_hex: member_text(Some(view), "payload_hex")?,
        payload: view.get("payload").cloned(),
    };
    Some((member_text(Some(view), "id")?, event))
}

/// Gives each renamed value its name.
type Rename<'a> = dyn FnMut(&Value) -> Value + 'a;

fn scrubbed(value: &Value, rules: &ClientFixtureRulesV1, rename: &mut Rename<'_>) -> Value {
    match value {
        Value::Object(members) => Value::Object(
            members
                .iter()
                .filter_map(|(name, member)| {
                    let member = scrubbed_member(name, member, rules, rename)?;
                    Some((name.clone(), member))
                })
                .collect(),
        ),
        Value::Array(elements) => elements
            .iter()
            .map(|element| scrubbed(element, rules, rename))
            .collect(),
        other => other.clone(),
    }
}

fn scrubbed_member(
    name: &str,
    value: &Value,
    rules: &ClientFixtureRulesV1,
    rename: &mut Rename<'_>,
) -> Option<Value> {
    if rules.drop.contains(name) {
        None
    } else if rules.label.contains(name) {
        Some(renamed(value, rename))
    } else {
        Some(scrubbed(value, rules, rename))
    }
}

fn renamed(value: &Value, rename: &mut Rename<'_>) -> Value {
    match value {
        Value::Null => Value::Null,
        Value::Array(elements) => elements
            .iter()
            .map(|element| renamed(element, rename))
            .collect(),
        other => rename(other),
    }
}

fn canonical_number(number: &Number) -> Cbor {
    let unsigned = number.as_u64().map(Cbor::from);
    unsigned
        .or_else(|| number.as_i64().map(Cbor::from))
        .unwrap_or_else(|| Cbor::Float(number.as_f64().unwrap_or_default()))
}

/// The deterministic CBOR form of a JSON value.
fn canonical(value: &Value) -> Cbor {
    match value {
        Value::Null => Cbor::Null,
        Value::Bool(flag) => Cbor::Bool(*flag),
        Value::Number(number) => canonical_number(number),
        Value::String(text) => Cbor::Text(text.clone()),
        Value::Array(elements) => Cbor::Array(elements.iter().map(canonical).collect()),
        Value::Object(members) => {
            let mut members: Vec<_> = members.iter().collect();
            // A shorter text key has the smaller encoded bytes.
            members.sort_by_key(|&(name, _)| (name.len(), name));
            Cbor::Map(members.into_iter().map(canonical_member).collect())
        }
    }
}

fn canonical_member((name, member): (&String, &Value)) -> (Cbor, Cbor) {
    (Cbor::Text(name.clone()), canonical(member))
}

/// The deterministic CBOR bytes of an outcome written as JSON.
///
/// A fixture's expected outcome is encoded with it, to be compared with the bytes a
/// transcript gives.
#[must_use]
pub fn client_outcome_bytes_v1(value: &Value) -> Vec<u8> {
    let encoded = encode_with_limit(&canonical(value), usize::MAX);
    encoded.unwrap_or_default()
}

fn event_entry(event: &Event, rules: &ClientFixtureRulesV1, rename: &mut Rename<'_>) -> Value {
    let (name, payload) = event.payload.as_ref().map_or_else(
        || ("payload_hex", Value::from(event.payload_hex.as_str())),
        |payload| ("payload", payload.clone()),
    );
    let mut entry = Map::new();
    entry.insert("event_type".to_owned(), json!(event.kind));
    let payload = scrubbed_member(name, &payload, rules, rename);
    entry.extend(payload.map(|payload| (name.to_owned(), payload)));
    Value::Object(entry)
}

fn operation_entry(item: &Item, rules: &ClientFixtureRulesV1, rename: &mut Rename<'_>) -> Value {
    let mut entry = Map::new();
    entry.insert("operation".to_owned(), json!(item.operation));
    if item.settled.is_none() {
        entry.insert("unsettled".to_owned(), Value::Bool(true));
    }
    if let Some((status, code)) = &item.settled {
        entry.insert("status".to_owned(), json!(status));
        entry.extend(code.iter().map(|code| ("code".to_owned(), json!(code))));
    }
    let fields: Map<String, Value> = item
        .fields
        .iter()
        .filter_map(|(pointer, value)| {
            let name = pointer.rsplit('/').next().unwrap_or_default();
            let value = scrubbed_member(name, value, rules, rename)?;
            Some((pointer.clone(), value))
        })
        .collect();
    if !fields.is_empty() {
        entry.insert("fields".to_owned(), Value::Object(fields));
    }
    Value::Object(entry)
}

impl Run {
    /// The index of the first operation whose answer names `id`.
    fn answered_with(&self, id: &str) -> Option<usize> {
        let id = id.as_bytes();
        let names = |item: &Item| item.answer.windows(id.len()).any(|w| w == id);
        self.items.iter().position(names)
    }

    fn claim_entries(&self) -> Vec<Value> {
        let mut entries: Vec<(usize, Vec<u8>, Value)> = self
            .claims
            .iter()
            .map(|((operation, resource), (state, replay_claim))| {
                let of = resource.last().and_then(|id| self.answered_with(id));
                let mut entry = Map::new();
                entry.insert("operation".to_owned(), json!(operation));
                entry.insert("of".to_owned(), json!(of));
                entry.insert("state".to_owned(), json!(state));
                entry.extend(
                    replay_claim
                        .iter()
                        .map(|claim| ("replay_claim".to_owned(), json!(claim))),
                );
                let entry = Value::Object(entry);
                (
                    of.unwrap_or(usize::MAX),
                    client_outcome_bytes_v1(&entry),
                    entry,
                )
            })
            .collect();
        entries.sort_by(|left, right| (left.0, &left.1).cmp(&(right.0, &right.1)));
        entries.into_iter().map(|(_, _, entry)| entry).collect()
    }

    fn outcome(&self, rules: &ClientFixtureRulesV1) -> Vec<u8> {
        let mut labels: Vec<Value> = Vec::new();
        let mut name_value = |value: &Value| {
            let index = labels
                .iter()
                .position(|known| known == value)
                .unwrap_or_else(|| {
                    labels.push(value.clone());
                    labels.len() - 1
                });
            json!(format!("label:{}", index + 1))
        };
        let operations: Vec<Value> = self
            .items
            .iter()
            .map(|item| operation_entry(item, rules, &mut name_value))
            .collect();
        let mut ordered: Vec<(u64, Vec<u8>, &String, &Event)> = self
            .events
            .iter()
            .map(|(id, event)| {
                let masked = event_entry(event, rules, &mut |_| json!("label"));
                (event.sequence, client_outcome_bytes_v1(&masked), id, event)
            })
            .collect();
        ordered.sort_by_cached_key(|entry| (entry.0, entry.1.clone(), entry.2));
        let events: Vec<Value> = ordered
            .into_iter()
            .map(|entry| event_entry(entry.3, rules, &mut name_value))
            .collect();
        let refused: Vec<Value> = self
            .refused
            .iter()
            .map(|(operation, status, code)| {
                json!({"operation": operation, "status": status, "code": code})
            })
            .collect();
        client_outcome_bytes_v1(&json!({
            "format": OUTCOME_FORMAT,
            "operations": operations,
            "events": events,
            "claims": self.claim_entries(),
            "refused_reads": refused,
        }))
    }
}

/// Judge a transcript and give the bytes of its canonical outcome.
///
/// # Errors
/// Returns [`TranscriptRejectionV1::Unavailable`] for a transcript that cannot be judged and
/// [`TranscriptRejectionV1::Fail`] for one that breaks a rule.
pub fn check_client_transcript_v1(
    contract: &GatewayContractV1,
    rules: &ClientFixtureRulesV1,
    transcript: &[u8],
) -> Result<Vec<u8>, TranscriptRejectionV1> {
    let (peer, exchanges) = read_transcript(transcript)?;
    if peer != rules.peer {
        return Err(TranscriptRejectionV1::Fail {
            rule: TranscriptRuleV1::PeerMismatch,
            exchange: 0,
        });
    }
    let mut run = Run::default();
    let mut lost = Vec::new();
    for request in &exchanges {
        contract
            .judge(request)
            .and_then(|judged| {
                let answer = request.answer.as_ref();
                contract.check_answer(peer, judged.operation, answer)?;
                lost.extend(request.dropped.then(|| judged.operation.id.clone()));
                run.apply(rules, request, &judged)
            })
            .map_err(|rule| TranscriptRejectionV1::Fail {
                rule,
                exchange: request.n,
            })?;
    }
    run.finish(rules)
        .and_then(|()| check_lost_answers(rules, &lost))?;
    Ok(run.outcome(rules))
}

/// The dropped exchanges must be those the case drops.
fn check_lost_answers(
    rules: &ClientFixtureRulesV1,
    lost: &[String],
) -> Result<(), TranscriptRejectionV1> {
    if lost == rules.lost_answers {
        return Ok(());
    }
    Err(TranscriptRejectionV1::Fail {
        rule: TranscriptRuleV1::LostAnswerMismatch,
        exchange: 0,
    })
}
