//! The CHC1 history checkpoint through its public operations. Record bytes and digests that the
//! tests craft are built here independently with `blake3` and `ciborium`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ciborium::value::Value;
use ed25519_dalek::{Signer as _, SigningKey};
use pos_conformance::{
    conformance_revocation_key_v1, conformance_revoked_key_id_v1, sign_history_checkpoint_v1,
    verify_history_checkpoint_v1, ConformanceCheckpointPositionV1 as Position,
    ConformanceGovernanceErrorV1 as Record, ConformanceHistoryCheckpointErrorV1 as Error,
    ConformanceHistoryCheckpointRequestV1 as Request, ConformanceHistoryCheckpointV1 as Checkpoint,
    ConformanceHistoryPredecessorV1 as Predecessor, ConformanceHistoryReadModeV1 as Mode,
    ConformanceKeyRefusalV1 as Refusal, ConformanceManifestKindV1, ConformanceManifestTrieV1,
    ConformanceRevocationKindV1 as Revocation, ConformanceSignedHistoryCheckpointV1 as Signed,
    ConformanceTrustAdmissionErrorV1 as AdmissionError, ConformanceTrustAdmissionV1,
    ConformanceTrustAnchorV1, ConformanceTrustPolicyV1, ConformanceTrustRoleV1 as Role,
    HistorySignerV1, ManifestNodeSourceV1, TrustPolicySnapshotV1,
    HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1, MAX_HISTORY_CHECKPOINT_BYTES_V1,
    MAX_HISTORY_CHECKPOINT_VALIDITY_SECONDS_V1,
};
use pos_core::{
    KeyIdentityV1, KeyRegistrationV1, KeyRegistryErrorV1, KeyRegistryStateV1, KeyRoleV1,
};
use pos_crypto::dsse::{key_id_v1, DsseEnvelopeV1, DsseParseErrorV1, DsseSignatureErrorV1};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_crypto::signing::public_key_from_verifying_key;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Outcome = Result<Signed, Error>;

const SNAPSHOT: &[u8] =
    include_bytes!("../../../fixtures/conformance/trust/conformance-test-only.tps1");
/// 2027-01-15T08:00:00Z.
const NOW: i64 = 1_800_000_000;
const ISSUED: &str = "2027-01-15T08:00:00Z";
/// 90 days after [`NOW`].
const UNTIL: &str = "2027-04-15T08:00:00Z";
const UNTIL_SECOND: i64 = 1_807_776_000;
const HISTORY: u8 = 10;
const REPORT: u8 = 7;
const EVALUATOR: u8 = 9;
const OPERATOR: u8 = 15;
/// The history key that replaces [`HISTORY`].
const NEXT: u8 = 16;

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(seed: u8) -> [u8; 32] {
    signing_key(seed).verifying_key().to_bytes()
}

fn key_id(seed: u8) -> [u8; 32] {
    key_id_v1(&signing_key(seed).verifying_key())
}

/// A CTP1 chain, its TPS1 snapshots and revocation nodes.
#[derive(Clone)]
struct Trust {
    chain: Vec<Vec<u8>>,
    /// The snapshot the next epoch binds.
    snapshot: Vec<u8>,
    /// The snapshot each epoch binds.
    bound: Vec<Vec<u8>>,
    nodes: Vec<Vec<u8>>,
}

impl Trust {
    fn new(edit: impl FnOnce(&mut ConformanceTrustPolicyV1)) -> TestResult<Self> {
        let mut trust = Self {
            chain: Vec::new(),
            snapshot: SNAPSHOT.to_vec(),
            bound: Vec::new(),
            nodes: Vec::new(),
        };
        trust.push(edit)?;
        Ok(trust)
    }

    fn standard() -> TestResult<Self> {
        Self::new(|_| {})
    }

    /// Append the next epoch, bound to the current snapshot, after `edit`.
    fn push(&mut self, edit: impl FnOnce(&mut ConformanceTrustPolicyV1)) -> TestResult {
        let mut policy = ConformanceTrustPolicyV1 {
            policy_id: "conformance-trust".to_owned(),
            epoch: self.chain.len() as u64 + 1,
            previous_policy_digest: self
                .chain
                .last()
                .map(|bytes| *blake3::hash(bytes).as_bytes()),
            trust_policy_snapshot_digest: *blake3::hash(&self.snapshot).as_bytes(),
            evaluator_release_roots: vec![public(EVALUATOR)],
            report_signing_roots: vec![public(REPORT)],
            history_signing_roots: vec![public(HISTORY)],
            trap_reproduction_roots: Vec::new(),
            non_interference_evidence_roots: Vec::new(),
            revocation_set_root: None,
            minimum_evaluator_protocol_version: "1.0.0".to_owned(),
            offline_valid_through: "2029-01-01T00:00:00Z".to_owned(),
            next_operator_public_key: None,
            operator_signature: [0; 64],
        };
        edit(&mut policy);
        policy.operator_signature = signing_key(OPERATOR)
            .sign(&policy.operator_signature_message_v1()?)
            .to_bytes();
        self.chain.push(policy.to_canonical_cbor()?);
        self.bound.push(self.snapshot.clone());
        Ok(())
    }

    /// Make the next epoch bind a successor of the current snapshot that revokes `key_id`.
    fn revoke_by_snapshot(&mut self, key_id: &[u8; 32]) -> TestResult {
        let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(&self.snapshot)?;
        snapshot.epoch += 1;
        snapshot.previous_snapshot_digest = Some(*blake3::hash(&self.snapshot).as_bytes());
        snapshot
            .revoked_key_ids
            .push(conformance_revoked_key_id_v1(key_id));
        snapshot.revoked_key_ids.sort_unstable();
        self.snapshot = snapshot.to_canonical_cbor()?;
        Ok(())
    }

    /// The revocation-set root of `entries`, whose nodes the trust keeps.
    fn revoke(&mut self, entries: &[(Revocation, [u8; 32])]) -> TestResult<Option<[u8; 32]>> {
        let inserts: BTreeMap<Vec<u8>, [u8; 32]> = entries
            .iter()
            .map(|(kind, digest)| (conformance_revocation_key_v1(*kind, digest), [0; 32]))
            .collect();
        let trie = ConformanceManifestTrieV1 {
            kind: ConformanceManifestKindV1::RevocationSet,
            source: &NoNodes,
        };
        let update = trie.apply(None, &inserts, &BTreeSet::new())?;
        self.nodes.extend(update.nodes.into_values());
        Ok(update.root)
    }

    /// The revocation-set root the newest policy names.
    fn current_revocation_root(&self) -> Option<[u8; 32]> {
        self.chain
            .last()
            .and_then(|bytes| ConformanceTrustPolicyV1::from_canonical_cbor(bytes).ok())
            .and_then(|policy| policy.revocation_set_root)
    }

    /// The digest of the policy at `index` of the chain.
    fn policy_digest(&self, index: usize) -> [u8; 32] {
        *blake3::hash(&self.chain[index]).as_bytes()
    }

    fn load(&self) -> Result<ConformanceTrustAdmissionV1<'_>, AdmissionError> {
        let chain: Vec<&[u8]> = self.chain.iter().map(Vec::as_slice).collect();
        let nodes: Vec<&[u8]> = self.nodes.iter().map(Vec::as_slice).collect();
        let snapshots: Vec<&[u8]> = self.bound.iter().map(Vec::as_slice).collect();
        ConformanceTrustAdmissionV1::from_chain_v1(
            &chain,
            &snapshots,
            &nodes,
            &public(OPERATOR),
            ConformanceTrustAnchorV1 {
                epoch: 1,
                policy_digest: self.policy_digest(0),
            },
            NOW,
        )
    }

    fn admission(&self) -> TestResult<ConformanceTrustAdmissionV1<'_>> {
        Ok(self.load()?)
    }
}

struct NoNodes;

impl ManifestNodeSourceV1 for NoNodes {
    type Error = Infallible;

    fn node(&self, _digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Infallible> {
        Ok(None)
    }
}

fn registered(
    role: KeyRoleV1,
    seed: u8,
) -> TestResult<(KeyRegistryStateV1, SigningKeyMaterial, KeyIdentityV1)> {
    let material = SigningKeyMaterial::new(signing_key(seed));
    let identity = KeyIdentityV1::new("conformance-history", role, 1);
    let mut registry = KeyRegistryStateV1::new();
    registry.register_key(KeyRegistrationV1::new(
        identity,
        material.material_digest(),
        Some(public_key_from_verifying_key(
            &signing_key(seed).verifying_key(),
        )),
    ))?;
    Ok((registry, material, identity))
}

const fn genesis() -> Predecessor<'static> {
    Predecessor::Genesis {
        store_id: "pigloros-conformance",
        store_nonce: [5; 32],
    }
}

/// Build on `previous` as the pinned checkpoint.
fn after(previous: &Signed) -> Predecessor<'_> {
    Predecessor::After {
        checkpoint: previous,
        anchor_digest: previous.digest(),
    }
}

/// The position of `envelope` when the history pin names it.
fn pinned(envelope: &[u8]) -> Position {
    Position::Pinned {
        digest: *blake3::hash(envelope).as_bytes(),
    }
}

const fn request(predecessor: Predecessor<'_>) -> Request<'_> {
    Request {
        predecessor,
        manifest_root: None,
        offline_valid_through: UNTIL,
    }
}

/// Sign with the key of `seed` registered under `role`.
fn sign_as(
    trust: &Trust,
    role: KeyRoleV1,
    seed: u8,
    second: i64,
    request: Request<'_>,
) -> TestResult<Outcome> {
    let (mut registry, key, identity) = registered(role, seed)?;
    let mut signer = HistorySignerV1 {
        registry: &mut registry,
        key: &key,
        identity,
    };
    Ok(sign_history_checkpoint_v1(
        request,
        &trust.admission()?,
        second,
        &mut signer,
    ))
}

fn sign(trust: &Trust, second: i64, request: Request<'_>) -> TestResult<Outcome> {
    let role = KeyRoleV1::ConformanceHistorySigning;
    sign_as(trust, role, HISTORY, second, request)
}

fn signed_genesis(trust: &Trust) -> TestResult<Signed> {
    Ok(sign(trust, NOW, request(genesis()))??)
}

/// A second checkpoint, which has every optional field.
fn signed_second(trust: &Trust) -> TestResult<Signed> {
    let first = signed_genesis(trust)?;
    let next = Request {
        manifest_root: Some([6; 32]),
        ..request(after(&first))
    };
    Ok(sign(trust, NOW, next)??)
}

fn verify_as(
    trust: &Trust,
    envelope: &[u8],
    second: i64,
    mode: Mode,
    position: Position,
) -> TestResult<Outcome> {
    Ok(verify_history_checkpoint_v1(
        envelope,
        &trust.admission()?,
        second,
        mode,
        position,
    ))
}

/// Verify above the pin, where every check applies.
fn verify_at(trust: &Trust, envelope: &[u8], second: i64, mode: Mode) -> TestResult<Outcome> {
    verify_as(trust, envelope, second, mode, Position::AbovePin)
}

fn verify(trust: &Trust, envelope: &[u8]) -> TestResult<Outcome> {
    verify_at(trust, envelope, NOW, Mode::Reader)
}

fn verify_pinned(trust: &Trust, envelope: &[u8]) -> TestResult<Outcome> {
    verify_as(trust, envelope, NOW, Mode::Reader, pinned(envelope))
}

fn refusal(outcome: Outcome) -> TestResult<Error> {
    outcome.err().ok_or_else(|| "accepted".into())
}

fn cbor(value: &Value) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)?;
    Ok(bytes)
}

fn fields_of(signed: &Signed) -> TestResult<Vec<Value>> {
    let bytes = signed.checkpoint().to_canonical_cbor()?;
    let value: Value = ciborium::from_reader(bytes.as_slice())?;
    value.into_array().map_err(|_| "not an array".into())
}

/// Recompute the record digest, the last field.
fn sealed(mut fields: Vec<Value>) -> TestResult<Vec<Value>> {
    fields.pop();
    let mut message = b"PiglorOS.ConformanceHistoryCheckpoint.v1\0".to_vec();
    message.extend(cbor(&Value::Array(fields.clone()))?);
    fields.push(Value::Bytes(blake3::hash(&message).as_bytes().to_vec()));
    Ok(fields)
}

/// An envelope of `fields` freshly signed by the key of `seed`.
fn envelope_of(fields: Vec<Value>, seed: u8) -> TestResult<Vec<u8>> {
    let payload = cbor(&Value::Array(fields))?;
    Ok(DsseEnvelopeV1::sign(
        HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1,
        payload,
        &signing_key(seed),
    )
    .to_canonical_json())
}

/// The envelope of `signed` with its payload replaced by `fields` under the old signature.
fn spliced(signed: &Signed, fields: Vec<Value>) -> TestResult<Vec<u8>> {
    let mut envelope: serde_json::Value = serde_json::from_slice(signed.envelope())?;
    envelope["payload"] = STANDARD.encode(cbor(&Value::Array(fields))?).into();
    Ok(serde_json::to_vec(&envelope)?)
}

fn with(fields: &[Value], index: usize, value: Value) -> Vec<Value> {
    let mut fields = fields.to_vec();
    fields[index] = value;
    fields
}

fn bytes(fill: u8) -> Value {
    Value::Bytes(vec![fill; 32])
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

fn uint(value: u64) -> Value {
    Value::Integer(value.into())
}

/// One other well-formed value for each field before the record digest.
fn other_values() -> Vec<Value> {
    vec![
        text("CHX1"),
        uint(2),
        text("other-store"),
        bytes(9),
        uint(3),
        bytes(9),
        bytes(8),
        bytes(9),
        bytes(9),
        text("2027-01-15T08:00:01Z"),
        text("2027-04-14T08:00:00Z"),
    ]
}

fn golden_payload(trust: &Trust) -> Vec<u8> {
    let mut fields = b"\x64CHC1\x01\x74pigloros-conformance\x58\x20".to_vec();
    fields.extend([5; 32]);
    fields.extend(b"\x01\xf6\xf6\x58\x20");
    fields.extend(trust.policy_digest(0));
    fields.extend(b"\x58\x20");
    fields.extend(blake3::hash(SNAPSHOT).as_bytes());
    fields.extend(b"\x742027-01-15T08:00:00Z\x742027-04-15T08:00:00Z");
    let mut message = b"PiglorOS.ConformanceHistoryCheckpoint.v1\0\x8b".to_vec();
    message.extend(&fields);
    let mut payload = vec![0x8c];
    payload.extend(fields);
    payload.extend(b"\x58\x20");
    payload.extend(blake3::hash(&message).as_bytes());
    payload
}

#[test]
fn a_genesis_checkpoint_has_the_golden_bytes() -> TestResult {
    let trust = Trust::standard()?;
    let signed = signed_genesis(&trust)?;
    let expected = DsseEnvelopeV1::sign(
        "application/vnd.pigloros.conformance.history-checkpoint.v1+cbor",
        golden_payload(&trust),
        &signing_key(HISTORY),
    )
    .to_canonical_json();
    assert_eq!(signed.envelope(), expected);
    assert_eq!(signed.digest(), *blake3::hash(&expected).as_bytes());
    assert_eq!(verify(&trust, &expected)??, signed);
    let record = signed.checkpoint();
    assert_eq!(record.validate(), Ok(()));
    assert_eq!(record.computed_record_digest(), record.record_digest);
    let encoded = record.to_canonical_cbor()?;
    assert_eq!(encoded, golden_payload(&trust));
    assert_eq!(Checkpoint::from_canonical_cbor(&encoded)?, *record);
    Ok(())
}

#[test]
fn the_next_checkpoint_follows_its_predecessor() -> TestResult {
    let trust = Trust::standard()?;
    let first = signed_genesis(&trust)?;
    let second = signed_second(&trust)?;
    assert_eq!(first.checkpoint().manifest_root, None);
    let record = second.checkpoint();
    assert_eq!(record.sequence, 2);
    assert_eq!(record.previous_checkpoint_digest, Some(first.digest()));
    assert_eq!(record.manifest_root, Some([6; 32]));
    assert_eq!(record.store_id, first.checkpoint().store_id);
    assert_eq!(record.store_nonce, first.checkpoint().store_nonce);
    assert_eq!(verify(&trust, second.envelope())??, second);
    Ok(())
}

#[test]
fn the_largest_record_is_small() -> TestResult {
    let trust = Trust::standard()?;
    let mut record = signed_second(&trust)?.checkpoint().clone();
    record.store_id = "a".repeat(128);
    record.sequence = u64::MAX;
    record.record_digest = record.computed_record_digest();
    assert_eq!(record.to_canonical_cbor()?.len(), 392);
    assert_eq!(MAX_HISTORY_CHECKPOINT_BYTES_V1, 65_536);
    assert_eq!(MAX_HISTORY_CHECKPOINT_VALIDITY_SECONDS_V1, 7_776_000);
    Ok(())
}

#[test]
fn validate_checks_the_field_rules_and_the_record_digest() -> TestResult {
    let trust = Trust::standard()?;
    let mut record = signed_second(&trust)?.checkpoint().clone();
    assert_eq!(record.validate(), Ok(()));
    record.sequence += 1;
    assert_eq!(record.validate(), Err(Record::RecordDigestMismatch));
    record.store_id.clear();
    record.record_digest = record.computed_record_digest();
    assert_eq!(record.validate(), Err(Record::FieldOutOfBounds));
    Ok(())
}

#[test]
fn a_changed_field_without_a_new_record_digest_is_refused() -> TestResult {
    let trust = Trust::standard()?;
    let signed = signed_second(&trust)?;
    let fields = fields_of(&signed)?;
    let mut changes = other_values();
    changes.push(bytes(9));
    for (index, value) in changes.into_iter().enumerate() {
        let envelope = spliced(&signed, with(&fields, index, value))?;
        let expected = if index < 2 {
            Record::UnsupportedSchemaVersion
        } else {
            Record::RecordDigestMismatch
        };
        assert_eq!(
            refusal(verify(&trust, &envelope)?)?,
            Error::Record(expected),
            "field {index}"
        );
    }
    Ok(())
}

#[test]
fn a_changed_and_resealed_field_fails_the_old_signature() -> TestResult {
    let trust = Trust::standard()?;
    let signed = signed_second(&trust)?;
    let fields = fields_of(&signed)?;
    for (index, value) in other_values().into_iter().enumerate().skip(2) {
        let envelope = spliced(&signed, sealed(with(&fields, index, value))?)?;
        let expected = match index {
            7 => Error::TrustPolicyNotOnChain,
            8 => Error::SnapshotBinding,
            _ => Error::Signature(DsseSignatureErrorV1::InvalidSignature),
        };
        assert_eq!(
            refusal(verify(&trust, &envelope)?)?,
            expected,
            "field {index}"
        );
    }
    Ok(())
}

#[test]
fn a_signed_record_that_breaks_a_rule_is_refused() -> TestResult {
    let trust = Trust::standard()?;
    let fields = fields_of(&signed_second(&trust)?)?;
    let long = "a".repeat(129);
    let out_of_bounds = [
        (2, text("")),
        (2, text(&long)),
        (4, uint(0)),
        (4, uint(1)),
        (5, Value::Null),
        (9, text("2027-01-15 08:00:00Z")),
        (10, text("2027-04-15")),
        (2, text("Store")),
        (2, text("-store")),
        (2, text("a-p-b")),
        (2, text("a-b-c")),
        (2, text("a/b")),
        (2, text("a..b")),
        (2, text("a.lock")),
        (10, text(ISSUED)),
        (10, text("2027-01-15T07:59:59Z")),
        (10, text("2027-04-15T08:00:01Z")),
    ];
    for (index, value) in out_of_bounds {
        let envelope = envelope_of(sealed(with(&fields, index, value))?, HISTORY)?;
        assert_eq!(
            refusal(verify(&trust, &envelope)?)?,
            Error::Record(Record::FieldOutOfBounds),
            "field {index}"
        );
    }
    let mut short = fields.clone();
    short.remove(6);
    let mut malformed = vec![short, with(&fields, 3, Value::Bytes(vec![5; 31]))];
    malformed.extend((2..11).map(|index| with(&fields, index, Value::Bool(true))));
    for fields in malformed {
        let envelope = envelope_of(sealed(fields)?, HISTORY)?;
        assert_eq!(
            refusal(verify(&trust, &envelope)?)?,
            Error::Record(Record::InvalidEncoding)
        );
    }
    Ok(())
}

#[test]
fn a_bad_envelope_is_refused() -> TestResult {
    let trust = Trust::standard()?;
    let signed = signed_genesis(&trust)?;
    assert_eq!(
        refusal(verify(&trust, b"{}")?)?,
        Error::Envelope(DsseParseErrorV1::Malformed)
    );
    let oversized = vec![b' '; MAX_HISTORY_CHECKPOINT_BYTES_V1 + 1];
    assert_eq!(
        refusal(verify(&trust, &oversized)?)?,
        Error::Envelope(DsseParseErrorV1::Oversized)
    );
    let other_type = DsseEnvelopeV1::sign(
        "application/vnd.in-toto+json",
        signed.checkpoint().to_canonical_cbor()?,
        &signing_key(HISTORY),
    )
    .to_canonical_json();
    assert_eq!(refusal(verify(&trust, &other_type)?)?, Error::PayloadType);
    Ok(())
}

#[test]
fn only_a_history_root_signs_or_is_accepted() -> TestResult {
    let trust = Trust::standard()?;
    let fields = fields_of(&signed_genesis(&trust)?)?;
    let role = KeyRoleV1::ConformanceHistorySigning;
    for (seed, expected) in [
        (REPORT, Refusal::RoleMismatch),
        (EVALUATOR, Refusal::RoleMismatch),
        (20, Refusal::UnknownRoot),
    ] {
        let expected = Error::SignerNotAdmitted(expected);
        let signed = sign_as(&trust, role, seed, NOW, request(genesis()))?;
        assert_eq!(refusal(signed)?, expected);
        let envelope = envelope_of(fields.clone(), seed)?;
        assert_eq!(refusal(verify(&trust, &envelope)?)?, expected);
    }
    Ok(())
}

#[test]
fn an_identity_of_another_role_or_an_unregistered_key_does_not_sign() -> TestResult {
    let trust = Trust::standard()?;
    for role in [
        KeyRoleV1::ConformanceReportSigning,
        KeyRoleV1::ConformanceEvaluatorSigning,
    ] {
        let signed = sign_as(&trust, role, HISTORY, NOW, request(genesis()))?;
        assert_eq!(
            refusal(signed)?,
            Error::Signing(KeyRegistryErrorV1::SigningPurposeMismatch)
        );
    }
    let (_, key, identity) = registered(KeyRoleV1::ConformanceHistorySigning, HISTORY)?;
    let mut empty = KeyRegistryStateV1::new();
    let mut unregistered = HistorySignerV1 {
        registry: &mut empty,
        key: &key,
        identity,
    };
    let outcome = sign_history_checkpoint_v1(
        request(genesis()),
        &trust.admission()?,
        NOW,
        &mut unregistered,
    );
    assert!(matches!(outcome, Err(Error::Signing(_))));
    Ok(())
}

#[test]
fn a_later_revocation_refuses_the_signer_above_the_pin_only() -> TestResult {
    let standard = Trust::standard()?;
    let signed = signed_genesis(&standard)?;

    let mut by_policy = standard.clone();
    let root = by_policy.revoke(&[(Revocation::KeyId, key_id(HISTORY))])?;
    by_policy.push(|policy| policy.revocation_set_root = root)?;

    let mut by_snapshot = standard;
    by_snapshot.revoke_by_snapshot(&key_id(HISTORY))?;
    by_snapshot.push(|_| {})?;

    let expected = Error::SignerNotAdmitted(Refusal::Revoked);
    for trust in [by_policy, by_snapshot] {
        assert_eq!(refusal(verify(&trust, signed.envelope())?)?, expected);
        assert_eq!(verify_pinned(&trust, signed.envelope())??, signed);
        assert_eq!(refusal(sign(&trust, NOW, request(genesis()))?)?, expected);
    }
    Ok(())
}

#[test]
fn a_revoked_checkpoint_is_refused_in_both_modes() -> TestResult {
    let mut trust = Trust::standard()?;
    let signed = signed_genesis(&trust)?;
    let root = trust.revoke(&[(Revocation::Checkpoint, signed.digest())])?;
    trust.push(|policy| policy.revocation_set_root = root)?;
    for mode in [Mode::Reader, Mode::Writer] {
        for position in [pinned(signed.envelope()), Position::AbovePin] {
            let outcome = verify_as(&trust, signed.envelope(), NOW, mode, position)?;
            assert_eq!(refusal(outcome)?, Error::Revoked);
        }
    }
    let next = request(after(&signed));
    assert_eq!(refusal(sign(&trust, NOW, next)?)?, Error::Revoked);
    Ok(())
}

#[test]
fn an_unreadable_revocation_set_refuses_the_checkpoint() -> TestResult {
    let mut scratch = Trust::standard()?;
    let root = scratch.revoke(&[
        (Revocation::Checkpoint, [1; 32]),
        (Revocation::Checkpoint, [2; 32]),
    ])?;
    let mut policy_trust = Trust::new(|policy| policy.revocation_set_root = root)?;
    policy_trust.nodes = scratch.nodes;
    let signed = signed_genesis(&policy_trust)?;
    // Without the node at depth 2 a key lookup still ends, a checkpoint lookup does not.
    let mut kept = Vec::new();
    for node in &policy_trust.nodes {
        let value: Value = ciborium::from_reader(node.as_slice())?;
        if value.as_array().and_then(|fields| fields.get(2)) != Some(&uint(2)) {
            kept.push(node.clone());
        }
    }
    assert_eq!(kept.len() + 1, policy_trust.nodes.len());
    policy_trust.nodes = kept;
    assert_eq!(
        refusal(verify(&policy_trust, signed.envelope())?)?,
        Error::RevocationLookup(Refusal::RevocationSet)
    );
    let next = request(after(&signed));
    assert_eq!(
        refusal(sign(&policy_trust, NOW, next)?)?,
        Error::RevocationLookup(Refusal::RevocationSet)
    );
    Ok(())
}

#[test]
fn a_window_that_breaks_a_rule_is_not_signed() -> TestResult {
    let trust = Trust::standard()?;
    for until in [
        ISSUED,
        "2027-01-15T07:59:59Z",
        "2027-04-15T08:00:01Z",
        "soon",
    ] {
        let next = Request {
            offline_valid_through: until,
            ..request(genesis())
        };
        assert_eq!(
            refusal(sign(&trust, NOW, next)?)?,
            Error::Validity,
            "{until}"
        );
    }
    for second in [i64::MIN, -100_000_000_000] {
        assert_eq!(
            refusal(sign(&trust, second, request(genesis()))?)?,
            Error::Validity
        );
    }
    let short = Trust::new(|policy| {
        policy.offline_valid_through = "2027-04-15T07:59:59Z".to_owned();
    })?;
    assert_eq!(
        refusal(sign(&short, NOW, request(genesis()))?)?,
        Error::Validity
    );
    Ok(())
}

#[test]
fn a_checkpoint_is_not_issued_before_its_predecessor() -> TestResult {
    let trust = Trust::standard()?;
    let later = sign(&trust, NOW + 1, request(genesis()))??;
    let next = request(after(&later));
    assert_eq!(refusal(sign(&trust, NOW, next)?)?, Error::Validity);
    assert!(sign(&trust, NOW + 1, next)?.is_ok());
    Ok(())
}

#[test]
fn the_issue_instant_is_the_trusted_second_in_utc() -> TestResult {
    let until_2200 = "2200-01-01T00:00:00Z";
    let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(SNAPSHOT)?;
    snapshot.offline_valid_through = until_2200.to_owned();
    let mut trust = Trust {
        chain: Vec::new(),
        snapshot: snapshot.to_canonical_cbor()?,
        bound: Vec::new(),
        nodes: Vec::new(),
        bound: Vec::new(),
    };
    trust.push(|policy| policy.offline_valid_through = until_2200.to_owned())?;
    for (second, issued, until) in [
        (NOW, ISSUED, UNTIL),
        // The first day of a 400-year cycle.
        (951_868_800, "2000-03-01T00:00:00Z", "2000-03-02T00:00:00Z"),
        // The first of May, with minutes and seconds that differ.
        (
            1_809_176_707,
            "2027-05-01T13:05:07Z",
            "2027-05-02T00:00:00Z",
        ),
        // The last day of a 400-year cycle, and a year after the next skipped leap day.
        (951_782_400, "2000-02-29T00:00:00Z", "2000-03-01T00:00:00Z"),
        (
            4_139_078_400,
            "2101-03-01T00:00:00Z",
            "2101-03-02T00:00:00Z",
        ),
        (
            1_835_481_599,
            "2028-02-29T23:59:59Z",
            "2028-03-01T00:00:00Z",
        ),
        (
            1_835_481_600,
            "2028-03-01T00:00:00Z",
            "2028-03-02T00:00:00Z",
        ),
    ] {
        let next = Request {
            offline_valid_through: until,
            ..request(genesis())
        };
        let signed = sign(&trust, second, next)??;
        assert_eq!(signed.checkpoint().issued_at, issued);
    }
    Ok(())
}

#[test]
fn an_unusable_predecessor_or_store_id_is_not_signed() -> TestResult {
    let trust = Trust::standard()?;
    let out_of_bounds = Error::Record(Record::FieldOutOfBounds);
    let unnamed = Predecessor::Genesis {
        store_id: "",
        store_nonce: [5; 32],
    };
    assert_eq!(
        refusal(sign(&trust, NOW, request(unnamed))?)?,
        out_of_bounds
    );
    let fields = fields_of(&signed_second(&trust)?)?;
    let last = envelope_of(sealed(with(&fields, 4, uint(u64::MAX)))?, HISTORY)?;
    let last = verify(&trust, &last)??;
    let next = request(after(&last));
    assert_eq!(refusal(sign(&trust, NOW, next)?)?, out_of_bounds);
    Ok(())
}

#[test]
fn the_named_policy_must_be_on_the_chain() -> TestResult {
    let trust = Trust::standard()?;
    let signed = signed_genesis(&trust)?;
    let other = Trust::new(|policy| policy.policy_id = "other-trust".to_owned())?;
    assert_eq!(
        refusal(verify(&other, signed.envelope())?)?,
        Error::TrustPolicyNotOnChain
    );
    let next = request(after(&signed));
    assert_eq!(
        refusal(sign(&other, NOW, next)?)?,
        Error::TrustPolicyNotOnChain
    );
    Ok(())
}

#[test]
fn a_newer_chain_accepts_the_checkpoint_within_its_own_policy_bound() -> TestResult {
    let mut trust = Trust::new(|policy| {
        policy.offline_valid_through = UNTIL.to_owned();
    })?;
    let signed = signed_genesis(&trust)?;
    trust.push(|_| {})?;
    assert_eq!(verify(&trust, signed.envelope())??, signed);
    let next = sign(&trust, NOW, request(after(&signed)))??;
    assert_eq!(
        next.checkpoint().current_trust_policy_object,
        trust.policy_digest(1)
    );

    // The bound is the named policy's, not the longer one of the current policy.
    let mut short = Trust::new(|policy| {
        policy.offline_valid_through = "2027-04-15T07:59:59Z".to_owned();
    })?;
    let fields = sealed(with(
        &fields_of(&signed)?,
        7,
        Value::Bytes(short.policy_digest(0).to_vec()),
    ))?;
    short.push(|_| {})?;
    let envelope = envelope_of(fields, HISTORY)?;
    assert_eq!(
        refusal(verify(&short, &envelope)?)?,
        Error::BeyondTrustPolicy
    );
    Ok(())
}

#[test]
fn only_a_reader_refuses_a_future_or_stale_checkpoint() -> TestResult {
    let trust = Trust::standard()?;
    let signed = signed_genesis(&trust)?;
    let envelope = signed.envelope();
    let early = verify_at(&trust, envelope, NOW - 1, Mode::Reader)?;
    assert_eq!(refusal(early)?, Error::IssuedInFuture);
    let last = verify_at(&trust, envelope, UNTIL_SECOND - 1, Mode::Reader)?;
    assert_eq!(last?, signed);
    let late = verify_at(&trust, envelope, UNTIL_SECOND, Mode::Reader)?;
    assert_eq!(refusal(late)?, Error::Stale);
    for second in [NOW - 1, UNTIL_SECOND] {
        assert_eq!(verify_at(&trust, envelope, second, Mode::Writer)??, signed);
    }
    Ok(())
}

#[test]
fn a_signed_record_must_name_a_policy_and_its_snapshot_on_the_chain() -> TestResult {
    let trust = Trust::standard()?;
    let fields = fields_of(&signed_second(&trust)?)?;
    for (index, expected) in [
        (7, Error::TrustPolicyNotOnChain),
        (8, Error::SnapshotBinding),
    ] {
        let envelope = envelope_of(sealed(with(&fields, index, bytes(9)))?, HISTORY)?;
        assert_eq!(refusal(verify(&trust, &envelope)?)?, expected);
    }
    Ok(())
}

#[test]
fn bytes_that_are_not_canonical_are_refused() -> TestResult {
    let trust = Trust::standard()?;
    let signed = signed_genesis(&trust)?;
    let mut spaced = signed.envelope().to_vec();
    spaced.push(b' ');
    assert_eq!(
        refusal(verify(&trust, &spaced)?)?,
        Error::Envelope(DsseParseErrorV1::Malformed)
    );
    let mut payload = signed.checkpoint().to_canonical_cbor()?;
    payload.push(0);
    let trailing = DsseEnvelopeV1::sign(
        HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1,
        payload,
        &signing_key(HISTORY),
    )
    .to_canonical_json();
    assert_eq!(
        refusal(verify(&trust, &trailing)?)?,
        Error::Record(Record::InvalidEncoding)
    );
    Ok(())
}

#[test]
fn an_admission_that_does_not_stand_refuses_in_both_modes() -> TestResult {
    let standard = Trust::standard()?;
    let signed = signed_genesis(&standard)?;

    // 2029-01-01T00:00:00Z, the end of the policy, after the admission was loaded.
    let end = 1_861_920_000;
    let stale = Error::SignerNotAdmitted(Refusal::SnapshotStale);
    for mode in [Mode::Reader, Mode::Writer] {
        let outcome = verify_at(&standard, signed.envelope(), end, mode)?;
        assert_eq!(refusal(outcome)?, stale);
    }
    for second in [end, i64::MAX] {
        assert_eq!(
            refusal(sign(&standard, second, request(genesis()))?)?,
            stale
        );
    }

    // A second epoch that does not link to the first rolls the chain back.
    let mut rolled_back = standard;
    rolled_back.push(|policy| policy.previous_policy_digest = None)?;
    let admission = rolled_back.admission()?;
    assert_eq!(admission.policy_at(&rolled_back.policy_digest(0)), None);
    let expected = Error::SignerNotAdmitted(Refusal::RolledBack);
    assert_eq!(refusal(verify(&rolled_back, signed.envelope())?)?, expected);
    assert_eq!(
        refusal(sign(&rolled_back, NOW, request(genesis()))?)?,
        expected
    );
    Ok(())
}

#[test]
fn a_signer_must_have_been_admitted_by_the_named_policy() -> TestResult {
    let signed = signed_genesis(&Trust::standard()?)?;
    let fields = fields_of(&signed)?;

    let mut revoking = Trust::standard()?;
    let root = revoking.revoke(&[(Revocation::KeyId, key_id(HISTORY))])?;
    let mut named = Trust::new(|policy| policy.revocation_set_root = root)?;
    named.nodes = revoking.nodes;
    let digest = Value::Bytes(named.policy_digest(0).to_vec());
    let envelope = envelope_of(sealed(with(&fields, 7, digest))?, HISTORY)?;
    assert_eq!(
        refusal(verify_pinned(&named, &envelope)?)?,
        Error::SignerNotAdmitted(Refusal::Revoked)
    );

    // A root of a newer epoch only did not exist when the older one was issued.
    let mut newer = Trust::standard()?;
    newer.push(|policy| policy.history_signing_roots = history_roots())?;
    let digest = Value::Bytes(newer.policy_digest(0).to_vec());
    let envelope = envelope_of(sealed(with(&fields, 7, digest))?, NEXT)?;
    for position in [pinned(&envelope), Position::AbovePin] {
        let outcome = verify_as(&newer, &envelope, NOW, Mode::Reader, position)?;
        assert_eq!(
            refusal(outcome)?,
            Error::SignerNotAdmitted(Refusal::UnknownRoot)
        );
    }
    Ok(())
}

/// The old and the new history key, as a root list.
fn history_roots() -> Vec<[u8; 32]> {
    let mut roots = vec![public(HISTORY), public(NEXT)];
    roots.sort_unstable();
    roots
}

/// The standard trust with a second epoch that drops, revokes or lists in its TPS1 the old key.
fn retired() -> TestResult<[(Trust, Refusal); 3]> {
    let mut dropped = Trust::standard()?;
    dropped.push(|policy| policy.history_signing_roots = vec![public(NEXT)])?;

    let mut revoked = Trust::standard()?;
    let root = revoked.revoke(&[(Revocation::KeyId, key_id(HISTORY))])?;
    revoked.push(|policy| {
        policy.history_signing_roots = vec![public(NEXT)];
        policy.revocation_set_root = root;
    })?;

    let mut listed = Trust::standard()?;
    listed.revoke_by_snapshot(&key_id(HISTORY))?;
    listed.push(|policy| policy.history_signing_roots = history_roots())?;

    Ok([
        (dropped, Refusal::UnknownRoot),
        (revoked, Refusal::Revoked),
        (listed, Refusal::Revoked),
    ])
}

#[test]
fn a_pinned_checkpoint_survives_its_signers_retirement_and_renews() -> TestResult {
    let signed = signed_genesis(&Trust::standard()?)?;
    let role = KeyRoleV1::ConformanceHistorySigning;
    for (trust, refused) in retired()? {
        let above = verify(&trust, signed.envelope())?;
        assert_eq!(refusal(above)?, Error::SignerNotAdmitted(refused));
        assert_eq!(verify_pinned(&trust, signed.envelope())??, signed);
        let next = sign_as(&trust, role, NEXT, NOW, request(after(&signed)))??;
        assert_eq!(next.checkpoint().sequence, 2);
        assert_eq!(verify(&trust, next.envelope())??, next);
    }
    Ok(())
}

#[test]
fn above_the_pin_a_signer_that_the_current_policy_admits_is_accepted() -> TestResult {
    let mut trust = Trust::standard()?;
    let signed = signed_genesis(&trust)?;
    trust.push(|policy| policy.history_signing_roots = history_roots())?;
    assert_eq!(verify(&trust, signed.envelope())??, signed);
    Ok(())
}

#[test]
fn a_writer_builds_only_on_the_pinned_checkpoint() -> TestResult {
    let trust = Trust::standard()?;
    let signed = signed_genesis(&trust)?;
    let other = Position::Pinned { digest: [9; 32] };
    let outcome = verify_as(&trust, signed.envelope(), NOW, Mode::Reader, other)?;
    assert_eq!(refusal(outcome)?, Error::NotPinned);
    let unpinned = Predecessor::After {
        checkpoint: &signed,
        anchor_digest: [9; 32],
    };
    assert_eq!(
        refusal(sign(&trust, NOW, request(unpinned))?)?,
        Error::NotPinned
    );
    Ok(())
}

#[test]
fn a_key_is_admitted_as_issued_by_a_policy_on_a_standing_chain() -> TestResult {
    let mut trust = Trust::standard()?;
    let root = trust.revoke(&[(Revocation::KeyId, key_id(HISTORY))])?;
    trust.push(|policy| {
        policy.history_signing_roots = vec![public(NEXT)];
        policy.revocation_set_root = root;
    })?;
    let admission = trust.admission()?;
    let issued = |policy: [u8; 32], seed| {
        admission.admit_key_issued_v1(&policy, Role::HistorySigning, &key_id(seed))
    };
    let first = trust.policy_digest(0);
    assert_eq!(
        issued(first, HISTORY),
        Ok(signing_key(HISTORY).verifying_key())
    );
    assert_eq!(issued(first, NEXT), Err(Refusal::UnknownRoot));
    assert_eq!(issued(first, REPORT), Err(Refusal::RoleMismatch));
    assert_eq!(issued([9; 32], HISTORY), Err(Refusal::PolicyNotOnChain));
    assert_eq!(
        issued(trust.policy_digest(1), HISTORY),
        Err(Refusal::UnknownRoot)
    );

    // The named policy's own set revokes; a current TPS1 listing is not read.
    let [_, (revoked, _), (listed, _)] = retired()?;
    let digest = listed.policy_digest(0);
    let outcome =
        listed
            .admission()?
            .admit_key_issued_v1(&digest, Role::HistorySigning, &key_id(HISTORY));
    assert_eq!(outcome, Ok(signing_key(HISTORY).verifying_key()));
    let mut naming = Trust::new(|policy| {
        policy.revocation_set_root = revoked.current_revocation_root();
    })?;
    naming.nodes = revoked.nodes;
    let digest = naming.policy_digest(0);
    let outcome =
        naming
            .admission()?
            .admit_key_issued_v1(&digest, Role::HistorySigning, &key_id(HISTORY));
    assert_eq!(outcome, Err(Refusal::Revoked));

    let mut rolled_back = Trust::standard()?;
    rolled_back.push(|policy| policy.previous_policy_digest = None)?;
    let digest = rolled_back.policy_digest(0);
    let outcome = rolled_back.admission()?.admit_key_issued_v1(
        &digest,
        Role::HistorySigning,
        &key_id(HISTORY),
    );
    assert_eq!(outcome, Err(Refusal::RolledBack));

    // A node of the named set that the lookup needs is missing.
    let mut scratch = Trust::standard()?;
    let root = scratch.revoke(&[(Revocation::KeyId, [1; 32]), (Revocation::KeyId, [2; 32])])?;
    let unreadable = Trust::new(|policy| policy.revocation_set_root = root)?;
    let digest = unreadable.policy_digest(0);
    let outcome = unreadable.admission()?.admit_key_issued_v1(
        &digest,
        Role::HistorySigning,
        &key_id(HISTORY),
    );
    assert_eq!(outcome, Err(Refusal::RevocationSet));
    Ok(())
}

#[test]
fn a_current_policy_must_not_outlive_its_snapshot() -> TestResult {
    // The fixture snapshot ends at 2030-01-01T00:00:00Z.
    let equal = Trust::new(|policy| {
        policy.offline_valid_through = "2030-01-01T00:00:00Z".to_owned();
    })?;
    assert!(equal.load().is_ok());
    let longer = Trust::new(|policy| {
        policy.offline_valid_through = "2030-01-01T00:00:01Z".to_owned();
    })?;
    assert_eq!(longer.load(), Err(AdmissionError::PolicyOutlivesSnapshot));

    // Only the current policy is bound to the supplied snapshot.
    let mut superseded = longer;
    superseded.push(|_| {})?;
    assert!(superseded.load().is_ok());
    Ok(())
}
