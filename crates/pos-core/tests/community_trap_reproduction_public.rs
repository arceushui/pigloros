//! The trap coordinate, its commitment, the lookup port types and the
//! owner-store trap records, checked against independently encoded bytes.

use ciborium::value::Value;
use pos_core::community_lifecycle::{
    trap_coordinate_commitment_v1, AttestationStepV1 as Step,
    CheckpointHighWaterInputV1 as HighWaterInput, CheckpointHighWaterV1 as HighWater,
    CommunityLifecycleErrorV1 as Error, CommunityTrapAdjudicationInputV1 as AdjudicationInput,
    CommunityTrapAdjudicationV1 as Adjudication, ComponentTrapClassV1 as Trap,
    HostArchitectureV1 as Architecture, LookupTrustV1, RetainedTrapInputFieldsV1 as RetainedFields,
    RetainedTrapInputV1 as Retained, RetainedTrapPlaintextV1 as Plaintext,
    TrapCaptureExportInputV1 as ExportInput, TrapCaptureExportV1 as Export,
    TrapCoordinateInputV1 as CoordinateInput, TrapCoordinateV1 as Coordinate,
    TrapLookupMissV1 as Miss, TrapMatchFieldV1 as Field, TrapPublicationPinInputV1 as PinInput,
    TrapPublicationPinV1 as Pin, TrapReproductionFindingV1 as Finding,
    TrapReproductionLookupPortV1 as Port, TrapRevocationBasisV1 as Basis,
    TrapWithdrawalCompletionInputV1 as CompletionInput, TrapWithdrawalCompletionV1 as Completion,
    TrapWithdrawalMarkerV1 as Marker, TrapWithdrawalPublicationV1 as Publication,
    TrapWithdrawalV1 as Withdrawal, TRAP_COORDINATE_BYTES_V1,
};
use pos_core::{Hash, TimelineId};

type Fallible<T> = Result<T, Box<dyn std::error::Error>>;
type TestResult = Fallible<()>;

const fn hash(byte: u8) -> Hash {
    Hash::from_bytes([byte; 32])
}
fn uint(value: u64) -> Value {
    Value::Integer(value.into())
}
fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}
fn store_nonce() -> [u8; 32] {
    blake3::hash(b"store nonce").into()
}
fn digest_value(byte: u8) -> Value {
    bytes(&[byte; 32])
}
fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}
fn encode(value: &Value) -> Fallible<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out)?;
    Ok(out)
}
fn record(magic: &[u8], fields: Vec<Value>) -> Fallible<Vec<u8>> {
    let mut values = vec![bytes(magic), uint(1)];
    values.extend(fields);
    encode(&Value::Array(values))
}
fn domain_hash(name: &str, preimage: &[u8]) -> Hash {
    let mut input = format!("PiglorOS.Community.{name}.v1").into_bytes();
    input.push(0);
    input.extend_from_slice(preimage);
    Hash::from_bytes(*blake3::hash(&input).as_bytes())
}

/// Where each CBOR head starts, its major type and argument, and its length.
/// Every argument in these records is one byte or less.
fn heads(encoded: &[u8]) -> Vec<(usize, u8, u8, usize)> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < encoded.len() {
        let (major, info) = (encoded[at] >> 5, encoded[at] & 0x1f);
        let (argument, length) = if info == 24 {
            (encoded[at + 1], 2)
        } else {
            (info, 1)
        };
        found.push((at, major, argument, length));
        at += length;
        if major == 2 || major == 3 {
            at += usize::from(argument);
        }
    }
    found
}

/// Every head written one width longer than preferred is refused.
fn assert_preferred_heads<T>(golden: &[u8], decode: impl Fn(&[u8]) -> Result<T, Error>) {
    for (at, major, argument, length) in heads(golden) {
        // Major type 7 is null, whose long form is `0xf8 0x16`.
        let wider = if length == 1 {
            vec![(major << 5) | 0x18, argument]
        } else {
            vec![(major << 5) | 0x19, 0, argument]
        };
        let mut changed = golden.to_vec();
        changed.splice(at..at + length, wider);
        let refused = decode(&changed).err();
        assert_eq!(refused, Some(Error::InvalidEncoding), "head at {at}");
    }
}

/// Zeroing any 32-byte value is refused, except the store nonce at `nonce`.
fn assert_nonzero_digests<T>(
    golden: &[u8],
    nonce: Option<usize>,
    decode: impl Fn(&[u8]) -> Result<T, Error>,
) {
    let values = heads(golden)
        .into_iter()
        .filter(|&(_, major, argument, _)| major == 2 && argument == 32);
    for (index, (at, _, _, length)) in values.enumerate() {
        let mut changed = golden.to_vec();
        changed[at + length..at + length + 32].fill(0);
        let expected = (nonce != Some(index)).then_some(Error::InvalidBinding);
        assert_eq!(decode(&changed).err(), expected, "value {index}");
    }
}

/// Every proper prefix, a trailing byte, another version, magic, field count or
/// head width, and input beyond the record bound are all refused.
fn assert_strict<T>(golden: &[u8], maximum: usize, decode: impl Fn(&[u8]) -> Result<T, Error>) {
    for length in 0..golden.len() {
        assert!(decode(&golden[..length]).is_err(), "prefix of {length}");
    }
    let mut trailing = golden.to_vec();
    trailing.push(0);
    assert_eq!(decode(&trailing).err(), Some(Error::InvalidEncoding));
    let mut version = golden.to_vec();
    version[6] = 2;
    assert_eq!(decode(&version).err(), Some(Error::UnsupportedVersion));
    // A changed field count, a changed magic and a text-string magic.
    for (at, byte) in [
        (0, golden[0] - 1),
        (0, golden[0] + 1),
        (2, golden[2] ^ 1),
        (1, 0x64),
    ] {
        let mut changed = golden.to_vec();
        changed[at] = byte;
        let refused = decode(&changed).err();
        assert_eq!(refused, Some(Error::InvalidEncoding), "byte {at}");
    }
    // At the bound the bytes are parsed; one more is refused unread.
    let at_bound = decode(&vec![0; maximum]).err();
    assert_eq!(at_bound, Some(Error::InvalidEncoding));
    let beyond = decode(&vec![0; maximum + 1]).err();
    assert_eq!(beyond, Some(Error::BoundsExceeded));
    assert_preferred_heads(golden, decode);
}

const fn coordinate_input() -> CoordinateInput {
    CoordinateInput {
        release_digest: hash(1),
        execution_profile_digest: hash(2),
        host_architecture: Architecture::Aarch64,
        prepared_invocation_digest: hash(3),
        trap_class: Trap::StackExhausted,
    }
}

fn coordinate_bytes() -> Fallible<Vec<u8>> {
    encode(&Value::Array(vec![
        digest_value(1),
        digest_value(2),
        uint(1),
        digest_value(3),
        uint(0),
        uint(5),
    ]))
}

#[test]
fn the_coordinate_has_one_exact_encoding() -> TestResult {
    let coordinate = Coordinate::new(coordinate_input())?;
    let golden = coordinate_bytes()?;
    assert_eq!(golden.len(), TRAP_COORDINATE_BYTES_V1);
    assert_eq!(*coordinate.to_canonical_cbor(), golden);
    let decoded = Coordinate::from_canonical_cbor(&golden)?;
    assert!(decoded == coordinate);
    assert!(*decoded.as_input() == coordinate_input());
    Ok(())
}

#[test]
fn the_coordinate_decoder_refuses_every_other_form() -> TestResult {
    let golden = coordinate_bytes()?;
    assert_preferred_heads(&golden, Coordinate::from_canonical_cbor);
    // Each of the three digests of the coordinate, zeroed in place.
    for start in [3, 37, 72] {
        let mut changed = golden.clone();
        changed[start..start + 32].fill(0);
        let refused = Coordinate::from_canonical_cbor(&changed).err();
        assert_eq!(refused, Some(Error::InvalidBinding), "{start}");
    }
    for bytes in [&golden[..105], &[golden.clone(), vec![0]].concat()] {
        let refused = Coordinate::from_canonical_cbor(bytes).err();
        assert_eq!(refused, Some(Error::InvalidEncoding));
    }
    // The array head, each digest head, the architecture, export and class.
    for (offset, byte) in [
        (0, 0x85),
        (1, 0x00),
        (35, 0x00),
        (69, 0x40),
        (69, 0x02),
        (70, 0x00),
        (104, 0x40),
        (104, 0x01),
        (105, 0x07),
    ] {
        let mut changed = golden.clone();
        changed[offset] = byte;
        assert!(
            Coordinate::from_canonical_cbor(&changed).is_err(),
            "{offset}"
        );
    }
    let zero = |release, profile, prepared| CoordinateInput {
        release_digest: release,
        execution_profile_digest: profile,
        prepared_invocation_digest: prepared,
        ..coordinate_input()
    };
    for input in [
        zero(Hash::zero(), hash(2), hash(3)),
        zero(hash(1), Hash::zero(), hash(3)),
        zero(hash(1), hash(2), Hash::zero()),
    ] {
        assert_eq!(Coordinate::new(input).err(), Some(Error::InvalidBinding));
    }
    Ok(())
}

#[test]
fn architectures_are_a_closed_set() {
    for (code, architecture) in [(0, Architecture::X86_64), (1, Architecture::Aarch64)] {
        assert_eq!(architecture.code(), code);
        assert_eq!(Architecture::from_code(u64::from(code)), Ok(architecture));
    }
    assert_eq!(Architecture::from_code(2), Err(Error::InvalidEncoding));
}

#[test]
fn the_commitment_is_keyed_by_the_salt() -> TestResult {
    let coordinate = Coordinate::new(coordinate_input())?;
    let mut preimage = b"PiglorOS.TrapCoordinateCommitment.v1\0".to_vec();
    preimage.extend(coordinate_bytes()?);
    let salt: [u8; 32] = blake3::hash(b"commitment salt").into();
    let other: [u8; 32] = blake3::hash(b"another salt").into();
    let expected = blake3::keyed_hash(&salt, &preimage);
    let commitment = trap_coordinate_commitment_v1(&coordinate, &salt);
    assert_eq!(commitment, Hash::from_bytes(*expected.as_bytes()));
    assert_ne!(
        commitment,
        trap_coordinate_commitment_v1(&coordinate, &other)
    );
    Ok(())
}

#[test]
fn miss_and_sub_reason_codes_are_stable() {
    let steps = [
        Step::BoundedParse,
        Step::PayloadType,
        Step::KeyAdmission,
        Step::Signature,
        Step::StatementShape,
        Step::SubjectDigest,
        Step::EmbeddedResult,
        Step::SubjectBinding,
        Step::PredicateMismatch,
    ];
    assert_eq!(steps.map(Step::code), [0, 1, 2, 3, 4, 5, 6, 7, 8]);
    let fields = [
        Field::Commitment,
        Field::Release,
        Field::Profile,
        Field::Architecture,
        Field::Export,
        Field::TrapClass,
        Field::NotReproduced,
        Field::ModeOrder,
        Field::ModeOutcome,
    ];
    assert_eq!(fields.map(Field::code), [0, 1, 2, 3, 4, 5, 6, 7, 8]);
    let bases = [
        Basis::ReleaseArtifact,
        Basis::ReleasePublisherKey,
        Basis::ReleaseOperatorDenial,
        Basis::SignerKey,
        Basis::EvaluatorRelease,
        Basis::SubjectAdapter,
    ];
    assert_eq!(bases.map(Basis::code), [0, 1, 2, 3, 4, 5]);
    let misses = [
        Miss::InvalidCoordinate,
        Miss::StoreUnavailable,
        Miss::CheckpointInvalid,
        Miss::CheckpointExpired,
        Miss::NotExtendingPin,
        Miss::CheckpointRolledBack,
        Miss::NoEvidence,
        Miss::NotCheckpointed,
        Miss::ObjectMissing,
        Miss::ObjectDigestMismatch,
        Miss::ObjectRemoved,
        Miss::AttestationInvalid(Step::Signature),
        Miss::EvaluatorReleaseInvalid,
        Miss::EvaluatorProtocolTooOld,
        Miss::EvaluatorProtocolMismatch,
        Miss::Mismatch(Field::Release),
        Miss::Revoked(Basis::SignerKey),
        Miss::Withdrawn,
        Miss::LimitationsMismatch,
    ];
    for (code, miss) in (0_u8..).zip(misses) {
        assert_eq!(miss.code(), code, "{miss:?}");
    }
}

fn pin_input() -> PinInput {
    PinInput {
        publication_store_id: "owner/store-1._a".to_owned(),
        store_nonce: store_nonce(),
        sequence: 7,
        checkpoint_digest: hash(5),
        checkpoint_issued_at: "2026-12-22T23:59:59Z".to_owned(),
    }
}

fn high_water_input() -> HighWaterInput {
    HighWaterInput {
        publication_store_id: "owner".to_owned(),
        store_nonce: store_nonce(),
        sequence: 8,
        checkpoint_digest: hash(6),
    }
}

/// A port double that answers from the trust it is handed.
struct PinEcho;

impl Port for PinEcho {
    fn lookup(
        &self,
        _coordinate: &Coordinate,
        _salt: &[u8; 32],
        failure: Hash,
        trust: &LookupTrustV1<'_>,
    ) -> Finding {
        let pin = trust.pin.as_input();
        match trust.high_water {
            None => Finding::Unverified(Miss::NoEvidence),
            Some(_) => Finding::Reproduced {
                attestation_digest: failure,
                result_digest: trust.anchor_policy_digest,
                checkpoint_sequence: pin.sequence,
                checkpoint_digest: pin.checkpoint_digest,
            },
        }
    }
}

#[test]
fn the_lookup_port_takes_trust_as_bytes_and_digests() -> TestResult {
    let coordinate = Coordinate::new(coordinate_input())?;
    let pin = Pin::new(pin_input())?;
    let high_water = HighWater::new(high_water_input())?;
    let mut trust = LookupTrustV1 {
        pin: &pin,
        high_water: None,
        operator_public_key: [1; 32],
        anchor_epoch: 1,
        anchor_policy_digest: hash(2),
        current_trust_snapshot: b"tps1",
        trusted_utc_second: 1,
    };
    let miss = PinEcho.lookup(&coordinate, &[0; 32], hash(3), &trust);
    assert_eq!(miss, Finding::Unverified(Miss::NoEvidence));
    trust.high_water = Some(&high_water);
    let found = PinEcho.lookup(&coordinate, &[0; 32], hash(3), &trust);
    let expected = Finding::Reproduced {
        attestation_digest: hash(3),
        result_digest: hash(2),
        checkpoint_sequence: 7,
        checkpoint_digest: hash(5),
    };
    assert_eq!(found, expected);
    Ok(())
}

fn adjudication_input() -> AdjudicationInput {
    AdjudicationInput {
        invocation_failure_digest: hash(1),
        quarantine_key_digest: hash(2),
        quarantine_revision_digest: hash(3),
        coordinate_commitment: hash(4),
        attestation_digest: hash(5),
        result_digest: hash(6),
        publication_store_id: "owner".to_owned(),
        store_nonce: [7; 32],
        checkpoint_sequence: 8,
        checkpoint_digest: hash(9),
        reexecution_trap_class: Trap::IntegerArithmetic,
        current_tps1_digest: hash(10),
        trn1_digest: hash(11),
        trusted_second: 12,
        evidence_not_after_micros: 13,
    }
}

fn adjudication_record(store_id: &str, second: u64, horizon: u64) -> Fallible<Vec<u8>> {
    record(
        b"CTJ1",
        vec![
            digest_value(1),
            digest_value(2),
            digest_value(3),
            digest_value(4),
            digest_value(5),
            digest_value(6),
            text(store_id),
            digest_value(7),
            uint(8),
            digest_value(9),
            uint(4),
            digest_value(10),
            digest_value(11),
            uint(second),
            uint(horizon),
        ],
    )
}

#[test]
fn ctj1_has_one_exact_strict_encoding() -> TestResult {
    let golden = adjudication_record("owner", 12, 13)?;
    let adjudication = Adjudication::new(adjudication_input())?;
    assert_eq!(*adjudication.to_canonical_cbor(), golden);
    assert_eq!(adjudication.digest(), domain_hash("CTJ1", &golden));
    let decoded = Adjudication::from_canonical_cbor(&golden)?;
    assert!(*decoded.as_input() == adjudication_input());
    assert_strict(&golden, 1024, Adjudication::from_canonical_cbor);
    assert_nonzero_digests(&golden, Some(6), Adjudication::from_canonical_cbor);
    Ok(())
}

#[test]
fn ctj1_refuses_invalid_fields() {
    type Change = fn(&mut AdjudicationInput);
    let cases: [(Change, Error); 13] = [
        (
            |i| i.invocation_failure_digest = Hash::zero(),
            Error::InvalidBinding,
        ),
        (
            |i| i.quarantine_key_digest = Hash::zero(),
            Error::InvalidBinding,
        ),
        (
            |i| i.quarantine_revision_digest = Hash::zero(),
            Error::InvalidBinding,
        ),
        (
            |i| i.coordinate_commitment = Hash::zero(),
            Error::InvalidBinding,
        ),
        (
            |i| i.attestation_digest = Hash::zero(),
            Error::InvalidBinding,
        ),
        (|i| i.result_digest = Hash::zero(), Error::InvalidBinding),
        (
            |i| i.checkpoint_digest = Hash::zero(),
            Error::InvalidBinding,
        ),
        (
            |i| i.current_tps1_digest = Hash::zero(),
            Error::InvalidBinding,
        ),
        (|i| i.trn1_digest = Hash::zero(), Error::InvalidBinding),
        (|i| i.publication_store_id.clear(), Error::InvalidBinding),
        (|i| i.checkpoint_sequence = 0, Error::InvalidBinding),
        (|i| i.trusted_second = u64::MAX, Error::BoundsExceeded),
        (|i| i.evidence_not_after_micros = 0, Error::BoundsExceeded),
    ];
    for (change, expected) in cases {
        let mut input = adjudication_input();
        change(&mut input);
        assert_eq!(Adjudication::new(input).err(), Some(expected));
    }
}

const PUBLICATION: Publication = Publication {
    attestation_digest: hash(2),
    ctw1_digest: hash(3),
    checkpoint_sequence: 4,
    checkpoint_digest: hash(5),
};

fn published_marker(basis: u64) -> Fallible<Vec<u8>> {
    record(
        b"TWM1",
        vec![
            digest_value(1),
            digest_value(2),
            digest_value(3),
            uint(basis),
            Value::Array(vec![uint(4), digest_value(5)]),
        ],
    )
}

fn erasure_marker() -> Fallible<Vec<u8>> {
    record(
        b"TWM1",
        vec![
            digest_value(1),
            Value::Null,
            Value::Null,
            uint(1),
            Value::Null,
        ],
    )
}

#[test]
fn twm1_nulls_follow_the_basis() -> TestResult {
    for (golden, withdrawal) in [
        (
            published_marker(0)?,
            Withdrawal::OwnerWithdrawal(PUBLICATION),
        ),
        (erasure_marker()?, Withdrawal::Erasure),
        (
            published_marker(2)?,
            Withdrawal::EvaluatorDefect(PUBLICATION),
        ),
    ] {
        let marker = Marker::new(hash(1), withdrawal)?;
        assert_eq!(*marker.to_canonical_cbor(), golden);
        assert_eq!(marker.digest(), domain_hash("TWM1", &golden));
        let decoded = Marker::from_canonical_cbor(&golden)?;
        assert_eq!(decoded.coordinate_commitment(), hash(1));
        assert!(decoded.withdrawal() == withdrawal);
        assert_strict(&golden, 256, Marker::from_canonical_cbor);
        assert_nonzero_digests(&golden, None, Marker::from_canonical_cbor);
    }
    for basis in [1, 3] {
        let refused = Marker::from_canonical_cbor(&published_marker(basis)?).err();
        assert_eq!(refused, Some(Error::InvalidEncoding), "{basis}");
    }
    Ok(())
}

#[test]
fn twm1_refuses_zero_links() {
    let zero = Some(Error::InvalidBinding);
    assert_eq!(Marker::new(Hash::zero(), Withdrawal::Erasure).err(), zero);
    for publication in [
        Publication {
            attestation_digest: Hash::zero(),
            ..PUBLICATION
        },
        Publication {
            ctw1_digest: Hash::zero(),
            ..PUBLICATION
        },
        Publication {
            checkpoint_digest: Hash::zero(),
            ..PUBLICATION
        },
        Publication {
            checkpoint_sequence: 0,
            ..PUBLICATION
        },
    ] {
        let withdrawal = Withdrawal::OwnerWithdrawal(publication);
        assert_eq!(Marker::new(hash(1), withdrawal).err(), zero);
    }
}

const COMPLETION: CompletionInput = CompletionInput {
    twm1_digest: hash(1),
    ctw1_digest: hash(2),
    checkpoint_sequence: 3,
    checkpoint_digest: hash(4),
};

#[test]
fn twf1_has_one_exact_strict_encoding() -> TestResult {
    let golden = record(
        b"TWF1",
        vec![digest_value(1), digest_value(2), uint(3), digest_value(4)],
    )?;
    let completion = Completion::new(COMPLETION)?;
    assert_eq!(*completion.to_canonical_cbor(), golden);
    assert_eq!(completion.digest(), domain_hash("TWF1", &golden));
    let decoded = Completion::from_canonical_cbor(&golden)?;
    assert!(*decoded.as_input() == COMPLETION);
    assert_strict(&golden, 256, Completion::from_canonical_cbor);
    assert_nonzero_digests(&golden, None, Completion::from_canonical_cbor);
    for input in [
        CompletionInput {
            twm1_digest: Hash::zero(),
            ..COMPLETION
        },
        CompletionInput {
            ctw1_digest: Hash::zero(),
            ..COMPLETION
        },
        CompletionInput {
            checkpoint_digest: Hash::zero(),
            ..COMPLETION
        },
        CompletionInput {
            checkpoint_sequence: 0,
            ..COMPLETION
        },
    ] {
        assert_eq!(Completion::new(input).err(), Some(Error::InvalidBinding));
    }
    Ok(())
}

fn export_input() -> ExportInput {
    ExportInput {
        coordinate_commitment: hash(1),
        trn1_digest: hash(2),
        trc1_digest: hash(3),
        destination_label: "offline laptop A".to_owned(),
        exported_at_second: 4,
    }
}

#[test]
fn tre1_has_one_exact_strict_encoding() -> TestResult {
    let golden = record(
        b"TRE1",
        vec![
            digest_value(1),
            digest_value(2),
            digest_value(3),
            text("offline laptop A"),
            uint(4),
        ],
    )?;
    let export = Export::new(export_input())?;
    assert_eq!(*export.to_canonical_cbor(), golden);
    assert_eq!(export.digest(), domain_hash("TRE1", &golden));
    let decoded = Export::from_canonical_cbor(&golden)?;
    assert!(*decoded.as_input() == export_input());
    assert_strict(&golden, 512, Export::from_canonical_cbor);
    assert_nonzero_digests(&golden, None, Export::from_canonical_cbor);
    Ok(())
}

#[test]
fn tre1_bounds_its_label_and_requires_its_links() -> TestResult {
    type Change = fn(&mut ExportInput);
    let with_label = |label: &str| {
        let mut input = export_input();
        input.destination_label = label.to_owned();
        Export::new(input)
    };
    with_label(&"a".repeat(128))?;
    with_label("\u{7f}\u{a0}")?;
    with_label("a ")?;
    for label in ["", "a\n", "a\0", "a\u{1f}", "a\u{80}", "a\u{9f}"] {
        assert_eq!(with_label(label).err(), Some(Error::InvalidBinding));
    }
    let long = with_label(&"a".repeat(129)).err();
    assert_eq!(long, Some(Error::BoundsExceeded));
    let zeroed: [Change; 3] = [
        |input| input.coordinate_commitment = Hash::zero(),
        |input| input.trn1_digest = Hash::zero(),
        |input| input.trc1_digest = Hash::zero(),
    ];
    for change in zeroed {
        let mut input = export_input();
        change(&mut input);
        assert_eq!(Export::new(input).err(), Some(Error::InvalidBinding));
    }
    Ok(())
}

#[test]
fn tpn1_and_chw1_have_exact_strict_encodings() -> TestResult {
    let golden = record(
        b"TPN1",
        vec![
            text("owner/store-1._a"),
            bytes(&store_nonce()),
            uint(7),
            digest_value(5),
            text("2026-12-22T23:59:59Z"),
        ],
    )?;
    let pin = Pin::new(pin_input())?;
    assert_eq!(*pin.to_canonical_cbor(), golden);
    assert_eq!(pin.digest(), domain_hash("TPN1", &golden));
    let decoded = Pin::from_canonical_cbor(&golden)?;
    assert!(*decoded.as_input() == pin_input());
    assert_strict(&golden, 256, Pin::from_canonical_cbor);
    assert_nonzero_digests(&golden, Some(0), Pin::from_canonical_cbor);

    let golden = record(
        b"CHW1",
        vec![
            text("owner"),
            bytes(&store_nonce()),
            uint(8),
            digest_value(6),
        ],
    )?;
    let high_water = HighWater::new(high_water_input())?;
    assert_eq!(*high_water.to_canonical_cbor(), golden);
    assert_eq!(high_water.digest(), domain_hash("CHW1", &golden));
    let decoded = HighWater::from_canonical_cbor(&golden)?;
    assert!(*decoded.as_input() == high_water_input());
    assert_strict(&golden, 256, HighWater::from_canonical_cbor);
    assert_nonzero_digests(&golden, Some(0), HighWater::from_canonical_cbor);
    Ok(())
}

#[test]
fn store_identifiers_follow_the_governance_rule() -> TestResult {
    let with_id = |id: &str| {
        let mut input = high_water_input();
        input.publication_store_id = id.to_owned();
        HighWater::new(input)
    };
    for id in ["0", "z9", "a.", "a_", "a/", "a-", &"a".repeat(128)] {
        with_id(id)?;
    }
    for id in [
        "", "A", "-a", ".a", "_a", "/a", "a b", "aB", "a:", "a\u{e9}",
    ] {
        assert_eq!(with_id(id).err(), Some(Error::InvalidBinding), "{id:?}");
    }
    let long = with_id(&"a".repeat(129)).err();
    assert_eq!(long, Some(Error::BoundsExceeded));
    let mut input = high_water_input();
    input.sequence = 0;
    assert_eq!(HighWater::new(input).err(), Some(Error::InvalidBinding));
    let mut input = high_water_input();
    input.checkpoint_digest = Hash::zero();
    assert_eq!(HighWater::new(input).err(), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn a_pin_time_is_an_exact_utc_second() -> TestResult {
    let with_time = |time: &str| {
        let mut input = pin_input();
        input.checkpoint_issued_at = time.to_owned();
        Pin::new(input)
    };
    for time in [
        "2024-02-29T00:00:00Z",
        "2000-02-29T00:00:00Z",
        "2023-02-28T00:00:00Z",
        "2026-04-30T00:00:00Z",
        "2026-01-31T00:00:00Z",
        "9999-12-31T23:59:59Z",
    ] {
        with_time(time)?;
    }
    for time in [
        "2026-12-22T23:59:59",
        "2026-12-22t23:59:59Z",
        "2026-12-22T23:59:59z",
        "2026/12-22T23:59:59Z",
        "2026-12/22T23:59:59Z",
        "2026-12-22T23.59:59Z",
        "2026-12-22T23:59.59Z",
        "+026-12-22T23:59:59Z",
        "2026-12-22T23:59:5aZ",
        "2023-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-13-01T00:00:00Z",
        "2026-01-00T00:00:00Z",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01T00:00:60Z",
    ] {
        assert_eq!(with_time(time).err(), Some(Error::InvalidBinding), "{time}");
    }
    let long = with_time("2026-12-22T23:59:59Z0").err();
    assert_eq!(long, Some(Error::BoundsExceeded));
    let mut input = pin_input();
    input.sequence = 0;
    assert_eq!(Pin::new(input).err(), Some(Error::InvalidBinding));
    let mut input = pin_input();
    input.publication_store_id.clear();
    assert_eq!(Pin::new(input).err(), Some(Error::InvalidBinding));
    let mut input = pin_input();
    input.checkpoint_digest = Hash::zero();
    assert_eq!(Pin::new(input).err(), Some(Error::InvalidBinding));
    Ok(())
}

#[test]
fn ctj1_times_stop_at_the_signed_maximum() -> TestResult {
    const MAXIMUM: u64 = i64::MAX.unsigned_abs();
    let at = |second: u64, horizon: u64| {
        let mut input = adjudication_input();
        input.trusted_second = second;
        input.evidence_not_after_micros = horizon;
        Adjudication::new(input)
    };
    for (second, horizon) in [(0, 1), (MAXIMUM, MAXIMUM)] {
        let encoded = at(second, horizon)?.to_canonical_cbor();
        let decoded = Adjudication::from_canonical_cbor(&encoded)?;
        assert_eq!(decoded.as_input().trusted_second, second);
        assert_eq!(decoded.as_input().evidence_not_after_micros, horizon);
    }
    for (second, horizon) in [(MAXIMUM + 1, 1), (0, MAXIMUM + 1), (0, 0)] {
        let bounds = Some(Error::BoundsExceeded);
        assert_eq!(at(second, horizon).err(), bounds);
        let encoded = adjudication_record("owner", second, horizon)?;
        assert_eq!(Adjudication::from_canonical_cbor(&encoded).err(), bounds);
    }
    Ok(())
}

#[test]
fn twm1_decodes_no_partly_null_form() -> TestResult {
    let checkpoint = Value::Array(vec![uint(4), digest_value(5)]);
    for basis in [0, 1, 2] {
        for present in 0..8_u8 {
            let field = |bit: u8, value: Value| {
                if present & bit == 0 {
                    Value::Null
                } else {
                    value
                }
            };
            let encoded = record(
                b"TWM1",
                vec![
                    digest_value(1),
                    field(1, digest_value(2)),
                    field(2, digest_value(3)),
                    uint(basis),
                    field(4, checkpoint.clone()),
                ],
            )?;
            let admitted = present == if basis == 1 { 0 } else { 7 };
            let expected = (!admitted).then_some(Error::InvalidEncoding);
            let refused = Marker::from_canonical_cbor(&encoded).err();
            assert_eq!(refused, expected, "{basis} {present}");
        }
    }
    Ok(())
}

#[test]
fn over_long_texts_are_refused_when_decoding() -> TestResult {
    let long_id = record(
        b"CHW1",
        vec![
            text(&"a".repeat(129)),
            digest_value(4),
            uint(8),
            digest_value(6),
        ],
    )?;
    let refused = HighWater::from_canonical_cbor(&long_id).err();
    assert_eq!(refused, Some(Error::BoundsExceeded));
    let long_label = record(
        b"TRE1",
        vec![
            digest_value(1),
            digest_value(2),
            digest_value(3),
            text(&"a".repeat(129)),
            uint(4),
        ],
    )?;
    let refused = Export::from_canonical_cbor(&long_label).err();
    assert_eq!(refused, Some(Error::BoundsExceeded));
    let long_time = record(
        b"TPN1",
        vec![
            text("owner"),
            digest_value(4),
            uint(7),
            digest_value(5),
            text("2026-12-22T23:59:59Z0"),
        ],
    )?;
    let refused = Pin::from_canonical_cbor(&long_time).err();
    assert_eq!(refused, Some(Error::BoundsExceeded));
    Ok(())
}

#[test]
fn every_record_with_a_store_identifier_applies_its_rule() -> TestResult {
    let long = "a".repeat(129);
    for (id, expected) in [
        ("A", Error::InvalidBinding),
        (long.as_str(), Error::BoundsExceeded),
    ] {
        let mut adjudication = adjudication_input();
        adjudication.publication_store_id = id.to_owned();
        assert_eq!(Adjudication::new(adjudication).err(), Some(expected));
        let mut pin = pin_input();
        pin.publication_store_id = id.to_owned();
        assert_eq!(Pin::new(pin).err(), Some(expected));

        let encoded = adjudication_record(id, 12, 13)?;
        let refused = Adjudication::from_canonical_cbor(&encoded).err();
        assert_eq!(refused, Some(expected));
        let encoded = record(
            b"TPN1",
            vec![
                text(id),
                digest_value(4),
                uint(7),
                digest_value(5),
                text("2026-12-22T23:59:59Z"),
            ],
        )?;
        assert_eq!(Pin::from_canonical_cbor(&encoded).err(), Some(expected));
    }
    Ok(())
}

const MAX_CIN1_BYTES: usize = 2_101_248;
const MAX_TRP1_BYTES: usize = 2_101_504;

const fn retained_fields() -> RetainedFields {
    RetainedFields {
        timeline: TimelineId::from_ulid(ulid::Ulid::from_bytes([1; 16])),
        generation: [2; 16],
        invocation_failure_digest: hash(3),
        member_binding_digest: hash(4),
        coordinate_commitment: hash(5),
        retention_id: [6; 16],
        scope_cover_digest: hash(7),
        envelope_artifact_digest: hash(8),
        plaintext_length: 9,
        evidence_not_after_micros: 10,
    }
}

#[test]
fn trn1_has_one_exact_strict_encoding() -> TestResult {
    let golden = record(
        b"TRN1",
        vec![
            bytes(&[1; 16]),
            bytes(&[2; 16]),
            digest_value(3),
            digest_value(4),
            digest_value(5),
            bytes(&[6; 16]),
            digest_value(7),
            digest_value(8),
            uint(9),
            uint(10),
        ],
    )?;
    let retained = Retained::new(retained_fields())?;
    assert_eq!(retained.to_canonical_cbor().as_slice(), golden);
    assert!(Retained::from_canonical_cbor(&golden)? == retained);
    assert!(retained.as_input() == &retained_fields());
    assert_eq!(retained.digest(), domain_hash("TRN1", &golden));
    assert_strict(&golden, 640, Retained::from_canonical_cbor);
    assert_nonzero_digests(&golden, None, Retained::from_canonical_cbor);
    Ok(())
}

#[test]
fn trn1_refuses_invalid_fields() {
    type Change = fn(&mut RetainedFields);
    let cases: [(Change, Error); 12] = [
        (
            |v| v.timeline = TimelineId::from_ulid(ulid::Ulid::from_bytes([0; 16])),
            Error::InvalidBinding,
        ),
        (|v| v.generation = [0; 16], Error::InvalidBinding),
        (
            |v| v.invocation_failure_digest = Hash::zero(),
            Error::InvalidBinding,
        ),
        (
            |v| v.member_binding_digest = Hash::zero(),
            Error::InvalidBinding,
        ),
        (
            |v| v.coordinate_commitment = Hash::zero(),
            Error::InvalidBinding,
        ),
        (
            |v| v.scope_cover_digest = Hash::zero(),
            Error::InvalidBinding,
        ),
        (
            |v| v.envelope_artifact_digest = Hash::zero(),
            Error::InvalidBinding,
        ),
        (|v| v.retention_id = [0; 16], Error::InvalidBinding),
        (|v| v.plaintext_length = 0, Error::BoundsExceeded),
        (
            |v| v.plaintext_length = MAX_TRP1_BYTES as u64 + 1,
            Error::BoundsExceeded,
        ),
        (|v| v.evidence_not_after_micros = 0, Error::BoundsExceeded),
        (
            |v| v.evidence_not_after_micros = u64::MAX,
            Error::BoundsExceeded,
        ),
    ];
    for (change, error) in cases {
        let mut fields = retained_fields();
        change(&mut fields);
        assert_eq!(Retained::new(fields).err(), Some(error));
    }
    for length in [1, MAX_TRP1_BYTES as u64] {
        let mut fields = retained_fields();
        fields.plaintext_length = length;
        assert!(Retained::new(fields).is_ok());
    }
}

fn trap_salt() -> [u8; 32] {
    blake3::hash(b"trap salt").into()
}

fn plaintext_record(cin1: &[u8]) -> Fallible<Vec<u8>> {
    record(
        b"TRP1",
        vec![
            bytes(cin1),
            bytes(&trap_salt()),
            Value::Array(vec![
                digest_value(1),
                digest_value(2),
                uint(1),
                digest_value(3),
                uint(0),
                uint(5),
            ]),
        ],
    )
}

#[test]
fn trp1_has_one_exact_strict_encoding() -> TestResult {
    let coordinate = Coordinate::new(coordinate_input())?;
    let golden = plaintext_record(b"cin1")?;
    let salt = trap_salt();
    let plaintext = Plaintext::new(b"cin1", &salt, coordinate)?;
    assert_eq!(plaintext.to_canonical_cbor().as_slice(), golden);
    let decoded = Plaintext::from_canonical_cbor(&golden)?;
    assert!(decoded == plaintext);
    assert_eq!(decoded.cin1(), b"cin1");
    assert_eq!(decoded.salt(), &salt);
    assert!(decoded.coordinate() == &coordinate);
    assert_strict(&golden, MAX_TRP1_BYTES, |encoded| {
        Plaintext::from_canonical_cbor(encoded).map(|_| ())
    });
    // The first 32-byte value is the salt, which is a key and not a digest.
    assert_nonzero_digests(&golden, Some(0), |encoded| {
        Plaintext::from_canonical_cbor(encoded).map(|_| ())
    });
    Ok(())
}

#[test]
fn trp1_bounds_the_invocation_bytes() -> TestResult {
    let coordinate = Coordinate::new(coordinate_input())?;
    let longest = vec![1; MAX_CIN1_BYTES + 1];
    let salt = trap_salt();
    for (length, expected) in [
        (0, Some(Error::InvalidBinding)),
        (1, None),
        (MAX_CIN1_BYTES, None),
        (MAX_CIN1_BYTES + 1, Some(Error::BoundsExceeded)),
    ] {
        let cin1 = &longest[..length];
        let built = Plaintext::new(cin1, &salt, coordinate);
        assert_eq!(built.err(), expected, "built {length}");
        let encoded = plaintext_record(cin1)?;
        let decoded = Plaintext::from_canonical_cbor(&encoded);
        assert_eq!(decoded.err(), expected, "decoded {length}");
    }
    Ok(())
}

#[test]
fn trp1_refuses_a_salt_of_another_length() -> TestResult {
    for (length, expected) in [(31, Error::InvalidEncoding), (33, Error::BoundsExceeded)] {
        let coordinate = Value::Array(vec![
            digest_value(1),
            digest_value(2),
            uint(1),
            digest_value(3),
            uint(0),
            uint(5),
        ]);
        let salt = bytes(&vec![11; length]);
        let encoded = record(b"TRP1", vec![bytes(b"cin1"), salt, coordinate])?;
        let refused = Plaintext::from_canonical_cbor(&encoded).err();
        assert_eq!(refused, Some(expected), "salt of {length}");
    }
    Ok(())
}
