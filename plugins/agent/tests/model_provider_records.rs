include!("model_provider_support/shared.rs");

use ciborium::value::Value;
use pos_core::ids::{EntityId, PluginId, TimelineId};
use pos_plugin_agent::protocol::choice::{
    AgentActionFieldsV2, AgentActionV2, ModelChoiceV1, ModelConfidenceV1, ProviderDecisionV2,
};
use pos_plugin_agent::protocol::content::{
    CatalogueEntryV1, ContentActV1, ContentObservationsV1, ContentReferenceV1, ContentRulesV1,
    ContentValueV1, EntityEntryV1, GoalV1, MemoryEntryV1, ObservedItemV1, PastActV1,
    PromptContentSectionsV1, PromptContentV1, RelationshipV1, RenderedActV1, ResidentStateV1,
    SpeakerStateV1, SpeechCatalogueV1, SpeechRenderContentV1, SpeechRenderSectionsV1,
};
use pos_plugin_agent::protocol::model::{
    AgentDecisionRequestV2, ConfigurationKindV1, ContentDigestsV1, ModelConfigurationV1,
    ProviderInputV1, ReplayCheckV1, ReplaySlotV1, RequestKindV1, TierV1,
};
use pos_plugin_agent::protocol::recording::{
    DecisionRecordBodyV2, DecisionRecordFieldsV2, DecisionRecordV2, EmbeddedRecordV1,
    IssuedRequestV1, ProviderRequestV2, RefusedReissueV1, ReissueRefusalV1, RequestIssuedRecordV1,
    RequestIssuedV1, UnsentDecisionV2, UnsentReasonV1,
};
use pos_plugin_agent::protocol::result::{
    scoring_token_bucket, DecisionOutcomeV2, LocalAttemptOutcomeV1, LocalAttemptRecordV1,
    MadeWordsV2, ModelNoActionV2, ProviderOutcomeV2, ProviderReportV2, ProviderResultV2,
    RenderOutcomeV2,
};
use pos_plugin_agent::protocol::{
    AgentDecisionError, AgentDecisionRequestV1, AgentProviderProvenanceV1, DecisionNoActionCodeV1,
};
use std::collections::BTreeSet;
use std::num::NonZeroU32;
use ulid::Ulid;

const PROVENANCE_KEY: [u8; 32] = [0x0B; 32];
const SECTION_KEYS: [[u8; 32]; 5] = [[0x50; 32], [0x51; 32], [0x52; 32], [0x53; 32], [0x54; 32]];
const SEED_DRAW: u64 = 0xFEDC_BA98_7654_3210;
const LOCAL: ModelConfigurationV1 = ModelConfigurationV1 {
    kind: ConfigurationKindV1::Local,
    digest: [0x31; 32],
};

/// Decision content as a caller gathers it.
type Sections = PromptContentSectionsV1<PastActV1>;

/// Decodes one record and encodes it again.
type Recode = fn(&[u8]) -> Result<Vec<u8>, AgentDecisionError>;

fn stranger() -> EntityId {
    entity(0x70)
}

fn rules() -> ContentRulesV1 {
    ContentRulesV1 {
        entities: BTreeSet::from([resident(), friend(), place()]),
        participant_kinds: BTreeSet::from([0, 1, 2]),
        fact_kinds: BTreeSet::from([1]),
        act_kinds: BTreeSet::from([1, 2, 3]),
        memory_kinds: BTreeSet::from([1, 2]),
    }
}

fn named(entity: EntityId, kind: u16, name: &str) -> EntityEntryV1 {
    EntityEntryV1::Named {
        entity,
        kind,
        display_name: name.to_owned(),
    }
}

const fn stand_in(rank: u16, kind: u16) -> EntityEntryV1 {
    EntityEntryV1::StandIn { rank, kind }
}

const fn act(
    kind: u16,
    target: Option<ContentReferenceV1>,
    reference: Option<ContentReferenceV1>,
    arguments: Vec<ContentValueV1>,
) -> ContentActV1 {
    ContentActV1 {
        kind,
        target,
        reference,
        arguments,
    }
}

fn fact(tick: u64, value: ContentValueV1) -> ObservedItemV1 {
    ObservedItemV1::Fact {
        tick,
        entity: resident(),
        kind: 1,
        value,
    }
}

fn heard(tick: u64, actor: EntityId, act: ContentActV1, words: &str) -> ObservedItemV1 {
    ObservedItemV1::Act {
        tick,
        actor,
        act,
        words: Some(words.to_owned()),
    }
}

const fn silent(tick: u64, actor: EntityId, act: ContentActV1) -> ObservedItemV1 {
    ObservedItemV1::Act {
        tick,
        actor,
        act,
        words: None,
    }
}

fn prompt_observations() -> ContentObservationsV1 {
    let greeting = act(
        2,
        Some(ContentReferenceV1::Entity(resident())),
        None,
        vec![ContentValueV1::Integer(-12)],
    );
    let visit = act(3, None, Some(ContentReferenceV1::Entity(place())), vec![]);
    ContentObservationsV1 {
        entities: vec![
            named(resident(), 1, "Ada"),
            named(friend(), 1, "Bo"),
            named(place(), 2, "Well"),
            stand_in(1, 0),
            stand_in(2, 1),
        ],
        observed: vec![
            fact(5, ContentValueV1::Entity(place())),
            fact(5, ContentValueV1::Boolean(true)),
            heard(4, friend(), greeting, "hello"),
            silent(3, friend(), visit),
            ObservedItemV1::Fact {
                tick: 5,
                entity: place(),
                kind: 1,
                value: ContentValueV1::Code(4),
            },
            silent(5, friend(), act(3, None, None, vec![])),
        ],
    }
}

const fn memory_entry(kind: u16, values: Vec<ContentValueV1>, score: i64) -> MemoryEntryV1 {
    MemoryEntryV1 {
        kind,
        values,
        score,
    }
}

const fn goal(goal: u16, progress: i64) -> GoalV1 {
    GoalV1 { goal, progress }
}

const fn held(entity: EntityId, familiarity: i64, trust: i64, affinity: i64) -> RelationshipV1 {
    RelationshipV1 {
        entity,
        familiarity,
        trust,
        affinity,
    }
}

fn prompt_state() -> ResidentStateV1 {
    ResidentStateV1 {
        resident: resident(),
        phase: 3,
        goals: vec![goal(4, 10), goal(2, -3)],
        relationships: vec![held(friend(), 100, -500, 7), held(place(), 1, 0, 0)],
    }
}

fn prompt_catalogue() -> Vec<CatalogueEntryV1> {
    let offer = act(2, Some(ContentReferenceV1::Entity(friend())), None, vec![]);
    let wait = act(1, None, None, vec![ContentValueV1::Code(5)]);
    vec![
        CatalogueEntryV1 {
            act: offer,
            topic: Some(8),
        },
        CatalogueEntryV1 {
            act: wait,
            topic: None,
        },
    ]
}

const fn past(tick: u64, act: ContentActV1) -> PastActV1 {
    PastActV1 { tick, act }
}

fn prompt_acts() -> Vec<PastActV1> {
    let unnamed = Some(ContentReferenceV1::StandIn(0));
    let to_friend = Some(ContentReferenceV1::Entity(friend()));
    let declined = act(3, to_friend, unnamed, vec![ContentValueV1::Boolean(false)]);
    vec![
        past(6, act(2, unnamed, None, vec![])),
        past(2, declined),
        past(6, act(1, None, None, vec![])),
    ]
}

fn prompt_sections() -> Sections {
    let pair = vec![ContentValueV1::Entity(friend()), ContentValueV1::Code(9)];
    Sections {
        observations: prompt_observations(),
        memory: vec![
            memory_entry(1, pair, 40),
            memory_entry(1, vec![ContentValueV1::Integer(300)], 40),
            memory_entry(2, vec![ContentValueV1::Entity(place())], 90),
        ],
        state: prompt_state(),
        catalogue: prompt_catalogue(),
        acts: prompt_acts(),
    }
}

fn speech_observations() -> ContentObservationsV1 {
    let wave = act(2, Some(ContentReferenceV1::Entity(place())), None, vec![]);
    ContentObservationsV1 {
        entities: vec![
            named(resident(), 1, "Ada"),
            named(place(), 2, "Well"),
            stand_in(1, 0),
            stand_in(2, 1),
            stand_in(3, 1),
        ],
        observed: vec![
            heard(6, resident(), wave, "hi"),
            ObservedItemV1::Fact {
                tick: 2,
                entity: place(),
                kind: 1,
                value: ContentValueV1::Code(4),
            },
        ],
    }
}

fn speech_sections() -> SpeechRenderSectionsV1 {
    let rendered = act(
        2,
        Some(ContentReferenceV1::StandIn(2)),
        Some(ContentReferenceV1::Entity(place())),
        vec![ContentValueV1::Integer(1)],
    );
    SpeechRenderSectionsV1 {
        observations: speech_observations(),
        memory: vec![memory_entry(2, vec![ContentValueV1::Entity(place())], -1)],
        state: SpeakerStateV1 {
            speaker: resident(),
            phase: 3,
        },
        catalogue: SpeechCatalogueV1 {
            topic: 8,
            template_id: "greet.v1".to_owned(),
            language: "en".to_owned(),
            length_cap: 280,
        },
        act: RenderedActV1 {
            topic: 8,
            act: rendered,
        },
    }
}

fn prompt() -> PromptContentV1 {
    PromptContentV1::try_new(prompt_sections(), &rules()).test_ok()
}

fn speech() -> SpeechRenderContentV1 {
    SpeechRenderContentV1::try_new(speech_sections(), &rules()).test_ok()
}

fn prompt_digests() -> ContentDigestsV1 {
    prompt().digests(&PROVENANCE_KEY, &SECTION_KEYS)
}

fn speech_digests() -> ContentDigestsV1 {
    speech().digests(&PROVENANCE_KEY, &SECTION_KEYS)
}

fn slot() -> ReplaySlotV1 {
    ReplaySlotV1 {
        subject: resident(),
        tick: 7,
        kind: RequestKindV1::Decision,
        ordinal: 0,
    }
}

fn render_slot() -> ReplaySlotV1 {
    ReplaySlotV1 {
        subject: resident(),
        tick: 9,
        kind: RequestKindV1::Render,
        ordinal: u16::MAX,
    }
}

fn request_v1(observed_through: u64) -> AgentDecisionRequestV1 {
    let provenance = AgentProviderProvenanceV1::try_new(
        PluginId::from_ulid(Ulid::from(span(0x20))),
        "1.0.0".to_owned(),
        [0xBB; 32],
        "local-1".to_owned(),
        "v1".to_owned(),
        [0xCC; 32],
    )
    .test_ok();
    AgentDecisionRequestV1::new(
        TimelineId::from_ulid(Ulid::from(span(0x00))),
        observed_through,
        resident(),
        7,
        [0xAA; 32],
        provenance,
    )
}

fn input() -> ProviderInputV1 {
    ProviderInputV1 {
        request_v1_digest: request_v1(42).hash().test_ok(),
        observation_digest: [1; 32],
        state_digest: [2; 32],
        content_root_digest: prompt_digests().root,
        prompt_digest: [3; 32],
        configuration: LOCAL,
        tier: TierV1::Recorded,
        run_id: [4; 16],
        phase: 2,
        seed_draw: SEED_DRAW,
        slot: slot(),
        consent_answer_digest: [5; 32],
    }
}

fn request_v2() -> AgentDecisionRequestV2 {
    AgentDecisionRequestV2 {
        request: request_v1(42),
        provider_input_digest: input().digest(),
    }
}

const fn check(slot: ReplaySlotV1, content: ContentDigestsV1) -> ReplayCheckV1 {
    ReplayCheckV1 {
        slot,
        content,
        render_digest: [6; 32],
        closure: LOCAL,
        catalogue_hash: [0xAA; 32],
        decoding_digest: [7; 32],
        seed_draw: SEED_DRAW,
    }
}

fn decision_check() -> ReplayCheckV1 {
    check(slot(), prompt_digests())
}

fn render_check() -> ReplayCheckV1 {
    check(render_slot(), speech_digests())
}

fn issued_decision() -> IssuedRequestV1 {
    IssuedRequestV1 {
        input: Some(input()),
        request_digest: request_v2().hash(),
        check: decision_check(),
        integrity_tag: decision_check().integrity_tag(&PROVENANCE_KEY),
        parent: None,
    }
}

fn issued_render() -> IssuedRequestV1 {
    IssuedRequestV1 {
        input: None,
        request_digest: [8; 32],
        check: render_check(),
        integrity_tag: render_check().integrity_tag(&PROVENANCE_KEY),
        parent: None,
    }
}

fn issued(body: IssuedRequestV1) -> Result<RequestIssuedRecordV1, AgentDecisionError> {
    RequestIssuedRecordV1::try_new(RequestIssuedV1::Issued(Box::new(body)))
}

fn refusal(
    slot: ReplaySlotV1,
    reason: ReissueRefusalV1,
) -> Result<RequestIssuedRecordV1, AgentDecisionError> {
    RequestIssuedRecordV1::try_new(RequestIssuedV1::Refused(RefusedReissueV1 {
        parent: issued(issued_render()).test_ok().digest(),
        slot,
        reason,
    }))
}

fn embedded(items: Vec<Value>) -> EmbeddedRecordV1 {
    EmbeddedRecordV1::try_from(to_cbor(&Value::Array(items))).test_ok()
}

/// An embedded record of exactly `length` bytes.
fn embedded_bytes(length: usize) -> Vec<u8> {
    let header = if length - 3 < 256 { 3 } else { 4 };
    let filler = Value::Bytes(vec![0; length - header]);
    to_cbor(&Value::Array(vec![filler]))
}

fn sized(length: usize) -> EmbeddedRecordV1 {
    EmbeddedRecordV1::try_from(embedded_bytes(length)).test_ok()
}

/// `speech.tell` to the friend on topic 8.
fn choice() -> ModelChoiceV1 {
    ModelChoiceV1::try_new(CatalogueEntryV1 {
        act: act(3, Some(ContentReferenceV1::Entity(friend())), None, vec![]),
        topic: Some(8),
    })
    .test_ok()
}

fn confidence(value: u32) -> ModelConfidenceV1 {
    ModelConfidenceV1::try_from(value).test_ok()
}

fn answer() -> ProviderDecisionV2 {
    ProviderDecisionV2::Answer {
        choice: choice(),
        confidence: confidence(2336),
    }
}

fn chosen() -> DecisionOutcomeV2 {
    DecisionOutcomeV2::Chosen {
        choice: choice(),
        confidence: confidence(2336),
    }
}

fn local_attempt(
    ordinal: u8,
    outcome: LocalAttemptOutcomeV1,
    loaded: bool,
    token_bucket: Option<u8>,
) -> LocalAttemptRecordV1 {
    LocalAttemptRecordV1 {
        ordinal,
        outcome,
        loaded_weights_digest: loaded.then(|| golden_digest("loaded_weights_digest")),
        mee1_digest: golden_digest("environment_cpu_digest"),
        token_bucket,
    }
}

fn failed_attempt() -> LocalAttemptRecordV1 {
    local_attempt(0, LocalAttemptOutcomeV1::EngineError, false, None)
}

fn answered_attempt(ordinal: u8) -> LocalAttemptRecordV1 {
    local_attempt(ordinal, LocalAttemptOutcomeV1::Answered, true, Some(15))
}

fn local(
    weight_vector_digest: Option<[u8; 32]>,
    attempts: Vec<LocalAttemptRecordV1>,
) -> ProviderReportV2 {
    ProviderReportV2::Local {
        weight_vector_digest,
        loaded_weights_digest: golden_digest("loaded_weights_digest"),
        mee1_digest: golden_digest("environment_cpu_digest"),
        attempts,
    }
}

const fn hosted(attempts: Vec<EmbeddedRecordV1>) -> ProviderReportV2 {
    ProviderReportV2::Hosted {
        served_model_digest: None,
        public_model_id: None,
        attempts,
    }
}

fn hosted_attempt() -> EmbeddedRecordV1 {
    embedded(vec![
        Value::from(0),
        Value::from(0),
        Value::Bytes(vec![0x0A; 32]),
    ])
}

const fn decided(
    outcome: DecisionOutcomeV2,
    provider: Option<ProviderReportV2>,
) -> ProviderResultV2 {
    ProviderResultV2 {
        outcome: ProviderOutcomeV2::Decision(outcome),
        provider,
    }
}

const fn no_action(
    reason: ModelNoActionV2,
    provider: Option<ProviderReportV2>,
) -> ProviderResultV2 {
    decided(DecisionOutcomeV2::NoAction(reason), provider)
}

const fn rendered(
    outcome: RenderOutcomeV2,
    provider: Option<ProviderReportV2>,
) -> ProviderResultV2 {
    ProviderResultV2 {
        outcome: ProviderOutcomeV2::Render(outcome),
        provider,
    }
}

const fn words() -> RenderOutcomeV2 {
    RenderOutcomeV2::Words {
        artifact_digest: [0x0D; 32],
        made: MadeWordsV2 {
            length_bucket: 3,
            check_code: 1,
        },
    }
}

fn decision_fields() -> DecisionRecordFieldsV2 {
    DecisionRecordFieldsV2 {
        request: ProviderRequestV2::Decision {
            request: Box::new(request_v2()),
            input: Box::new(input()),
        },
        reissued_in_place: false,
        integrity_tag: decision_check().integrity_tag(&PROVENANCE_KEY),
        slot: slot(),
        response_digest: Some(answer().response_digest()),
        result: decided(
            chosen(),
            Some(local(
                Some(golden_digest("weight_vector_digest")),
                vec![failed_attempt(), answered_attempt(1)],
            )),
        ),
    }
}

fn render_fields() -> DecisionRecordFieldsV2 {
    let speech_request = embedded(vec![
        Value::Bytes(b"SRQ1".to_vec()),
        Value::from(1),
        Value::from(5),
    ]);
    DecisionRecordFieldsV2 {
        request: ProviderRequestV2::Render {
            request: speech_request,
            request_hash: [8; 32],
        },
        reissued_in_place: false,
        integrity_tag: render_check().integrity_tag(&PROVENANCE_KEY),
        slot: render_slot(),
        response_digest: None,
        result: rendered(words(), Some(hosted(vec![]))),
    }
}

fn sent(fields: DecisionRecordFieldsV2) -> Result<DecisionRecordV2, AgentDecisionError> {
    DecisionRecordV2::try_new(DecisionRecordBodyV2::Sent(Box::new(fields)))
}

fn record(fields: DecisionRecordFieldsV2) -> DecisionRecordV2 {
    sent(fields).test_ok()
}

fn unsent(
    slot: ReplaySlotV1,
    reason: UnsentReasonV1,
) -> Result<DecisionRecordV2, AgentDecisionError> {
    DecisionRecordV2::try_new(DecisionRecordBodyV2::Unsent(Box::new(UnsentDecisionV2 {
        request: request_v1(42),
        slot,
        reason,
    })))
}

fn recode_slot(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    ReplaySlotV1::decode(bytes).map(|value| value.encode())
}

fn recode_input(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    ProviderInputV1::decode(bytes).map(|value| value.encode())
}

fn recode_request(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    AgentDecisionRequestV2::decode(bytes).map(|value| value.encode())
}

fn recode_check(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    ReplayCheckV1::decode(bytes).map(|value| value.encode())
}

fn recode_issued(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    RequestIssuedRecordV1::decode(bytes).map(|value| value.encode())
}

fn recode_record(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    DecisionRecordV2::decode(bytes).map(|value| value.encode())
}

fn recode_response(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    ProviderDecisionV2::decode(bytes).map(|value| value.encode())
}

fn recode_action(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    AgentActionV2::decode(bytes).map(|value| value.encode())
}

fn recode_attempt(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    LocalAttemptRecordV1::decode(bytes).map(|value| value.encode())
}

fn recode_prompt(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    PromptContentV1::decode(bytes, &rules()).map(|value| value.encode())
}

fn recode_speech(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    SpeechRenderContentV1::decode(bytes, &rules()).map(|value| value.encode())
}

const RECORDS: [(&str, Recode); 35] = [
    ("slot", recode_slot),
    ("render_slot", recode_slot),
    ("input", recode_input),
    ("input_live", recode_input),
    ("input_strict", recode_input),
    ("request", recode_request),
    ("decision_check", recode_check),
    ("render_check", recode_check),
    ("issued_decision", recode_issued),
    ("issued_render", recode_issued),
    ("issued_reissue", recode_issued),
    ("issued_render_reissue", recode_issued),
    ("issued_refused", recode_issued),
    ("issued_refused_consent", recode_issued),
    ("issued_refused_unavailable", recode_issued),
    ("issued_refused_changed", recode_issued),
    ("record_decision", recode_record),
    ("record_render", recode_record),
    ("record_reissued", recode_record),
    ("record_render_reissued", recode_record),
    ("record_revoked", recode_record),
    ("record_closed", recode_record),
    ("record_rejected", recode_record),
    ("record_withheld", recode_record),
    ("record_unsent_unavailable", recode_record),
    ("record_unsent_content", recode_record),
    ("record_unsent_too_large", recode_record),
    ("response_answer", recode_response),
    ("response_no_action", recode_response),
    ("action", recode_action),
    ("attempt_failed", recode_attempt),
    ("attempt_answered", recode_attempt),
    ("issued_refused_prompt", recode_issued),
    ("prompt_content", recode_prompt),
    ("speech_content", recode_speech),
];

#[test]
fn golden_vectors_are_decoded_and_encoded_exactly() {
    for (name, recode) in RECORDS {
        let bytes = golden_bytes(name);
        assert_eq!(recode(&bytes), Ok(bytes), "{name}");
    }
}

#[test]
fn a_float_anywhere_in_a_record_is_rejected() {
    for (name, recode) in RECORDS {
        for variant in with_a_float(&from_cbor(&golden_bytes(name))) {
            assert!(recode(&to_cbor(&variant)).is_err(), "{name}: {variant:?}");
        }
    }
}

#[test]
fn a_shortened_array_is_never_read_as_the_original_record() {
    for (name, recode) in RECORDS {
        for variant in cut_short(&from_cbor(&golden_bytes(name))) {
            let bytes = to_cbor(&variant);
            if let Ok(again) = recode(&bytes) {
                assert_eq!(again, bytes, "{name}");
            }
        }
    }
}

#[test]
fn trailing_and_oversized_input_is_rejected() {
    for (name, recode) in RECORDS {
        let mut bytes = golden_bytes(name);
        bytes.push(0);
        assert!(recode(&bytes).is_err(), "{name}");
        assert!(recode(&vec![0; 65_537]).is_err(), "{name}");
    }
}

#[test]
fn a_longer_integer_form_is_rejected() {
    let mut bytes = slot().encode();
    let tick = bytes.len() - 3;
    bytes.splice(tick..=tick, [0x18, 0x07]);
    assert_eq!(
        ReplaySlotV1::decode(&bytes),
        Err(AgentDecisionError::MalformedWire)
    );
}

#[test]
fn request_records_match_the_golden_vectors() {
    assert_golden("slot", &slot().encode());
    assert_golden("render_slot", &render_slot().encode());
    assert_golden("input", &input().encode());
    assert_golden("input_digest", &input().digest());
    assert_golden("request", &request_v2().encode());
    assert_golden("request_hash", &request_v2().hash());
}

#[test]
fn every_tier_and_refusal_reason_matches_its_golden_vector() {
    for (name, tier) in [
        ("input_live", TierV1::Live),
        ("input_strict", TierV1::Strict),
    ] {
        let mut bound = input();
        bound.tier = tier;
        assert_golden(name, &bound.encode());
    }
    for (name, reason) in [
        (
            "issued_refused_consent",
            ReissueRefusalV1::ConsentChangedAtReissue,
        ),
        (
            "issued_refused_unavailable",
            ReissueRefusalV1::ContentUnavailable,
        ),
        (
            "issued_refused_changed",
            ReissueRefusalV1::ContentChangedAtReissue,
        ),
        ("issued_refused_prompt", ReissueRefusalV1::PromptTooLarge),
    ] {
        assert_golden(name, &refusal(render_slot(), reason).test_ok().encode());
    }
}

#[test]
fn a_render_has_no_provider_input() {
    let mut bound = input();
    bound.slot = render_slot();
    assert_eq!(
        ProviderInputV1::decode(&bound.encode()),
        Err(AgentDecisionError::MalformedWire)
    );
}

#[test]
fn check_records_match_the_golden_vectors() {
    assert_golden("decision_check", &decision_check().encode());
    assert_golden("render_check", &render_check().encode());
    assert_golden("decision_check_digest", &decision_check().digest());
    assert_golden(
        "decision_tag",
        &decision_check().integrity_tag(&PROVENANCE_KEY),
    );
    assert_golden("render_tag", &render_check().integrity_tag(&PROVENANCE_KEY));
}

#[test]
fn request_issued_records_match_the_golden_vectors() {
    let decision = issued(issued_decision()).test_ok();
    let render = issued(issued_render()).test_ok();
    let mut reissue = issued_decision();
    reissue.parent = Some(decision.digest());
    let mut render_reissue = issued_render();
    render_reissue.parent = Some(render.digest());
    let refused = refusal(render_slot(), ReissueRefusalV1::StrictTierNoWords).test_ok();

    assert_golden("issued_decision", &decision.encode());
    assert_golden("issued_decision_digest", &decision.digest());
    assert_golden("issued_render", &render.encode());
    assert_golden("issued_render_digest", &render.digest());
    assert_golden("issued_reissue", &issued(reissue).test_ok().encode());
    assert_golden(
        "issued_render_reissue",
        &issued(render_reissue).test_ok().encode(),
    );
    assert_golden("issued_refused", &refused.encode());
    assert_eq!(
        decision.body(),
        &RequestIssuedV1::Issued(Box::new(issued_decision()))
    );
}

/// The decision fields with another outcome and no response digest.
fn without_response(result: ProviderResultV2) -> DecisionRecordFieldsV2 {
    let mut fields = decision_fields();
    fields.response_digest = None;
    fields.result = result;
    fields
}

#[test]
fn decision_records_match_the_golden_vectors() {
    let decision = record(decision_fields());
    let mut reissued = without_response(no_action(ModelNoActionV2::ConsentChangedBeforeSend, None));
    reissued.reissued_in_place = true;
    let mut render_reissued = render_fields();
    render_reissued.reissued_in_place = true;
    render_reissued.result = rendered(words(), Some(hosted(vec![hosted_attempt()])));

    assert_golden("record_decision", &decision.encode());
    assert_golden("record_decision_hash", &decision.hash());
    assert_golden("record_render", &record(render_fields()).encode());
    assert_golden("record_reissued", &record(reissued).encode());
    assert_golden("record_render_reissued", &record(render_reissued).encode());
    assert_eq!(
        decision.body(),
        &DecisionRecordBodyV2::Sent(Box::new(decision_fields()))
    );
}

#[test]
fn no_action_records_match_the_golden_vectors() {
    let one_attempt = || Some(local(None, vec![answered_attempt(0)]));
    let revoked = record(without_response(no_action(
        ModelNoActionV2::ConsentChangedBeforeCommit {
            consent_position: 812,
        },
        one_attempt(),
    )));
    let closed = record(without_response(no_action(
        ModelNoActionV2::ExchangeClosed,
        one_attempt(),
    )));
    let rejected = record(without_response(no_action(
        ModelNoActionV2::Provider(DecisionNoActionCodeV1::ProviderTimeout),
        Some(hosted(vec![hosted_attempt()])),
    )));
    let mut withheld = render_fields();
    withheld.result = rendered(
        RenderOutcomeV2::Withheld {
            reason: ModelNoActionV2::ContentCheck,
            made: Some(MadeWordsV2 {
                length_bucket: 4,
                check_code: 2,
            }),
        },
        one_attempt(),
    );
    let withheld = record(withheld);

    assert_golden("record_revoked", &revoked.encode());
    assert_golden("record_revoked_hash", &revoked.hash());
    assert_golden("record_closed", &closed.encode());
    assert_golden("record_closed_hash", &closed.hash());
    assert_golden("record_rejected", &rejected.encode());
    assert_golden("record_rejected_hash", &rejected.hash());
    assert_golden("record_withheld", &withheld.encode());
    assert_golden("record_withheld_hash", &withheld.hash());
}

#[test]
fn unsent_records_match_the_golden_vectors() {
    for (name, reason) in [
        (
            "record_unsent_unavailable",
            UnsentReasonV1::ProviderUnavailable,
        ),
        (
            "record_unsent_content",
            UnsentReasonV1::PromptContentInvalid,
        ),
        ("record_unsent_too_large", UnsentReasonV1::PromptTooLarge),
    ] {
        let kept = unsent(slot(), reason).test_ok();
        assert_golden(name, &kept.encode());
        assert_golden(&format!("{name}_hash"), &kept.hash());
        assert_eq!(DecisionRecordV2::decode(&kept.encode()), Ok(kept));
    }
    assert_eq!(
        unsent(render_slot(), UnsentReasonV1::PromptTooLarge),
        Err(AgentDecisionError::InconsistentModelRecord)
    );
    let bytes = golden_bytes("record_unsent_unavailable");
    for (path, value) in [
        (&[3, 3][..], Value::from(43)),
        (&[4][..], Value::Bytes(vec![0; 32])),
        (&[6][..], Value::from(2)),
    ] {
        let changed = patched(&bytes, path, value);
        assert!(DecisionRecordV2::decode(&changed).is_err(), "{path:?}");
    }
    let short = patched(&bytes, &[3], Value::Array(vec![]));
    assert_eq!(
        DecisionRecordV2::decode(&short),
        Err(AgentDecisionError::MalformedWire)
    );
}

#[test]
fn responses_actions_and_attempts_match_the_golden_vectors() {
    let action = AgentActionV2::try_new(AgentActionFieldsV2 {
        choice: choice(),
        confidence: confidence(2336),
        driver_tick: 7,
        catalogue_hash: [0xAA; 32],
        decision_record_hash: record(decision_fields()).hash(),
    })
    .test_ok();

    assert_golden("response_answer", &answer().encode());
    assert_golden("response_digest", &answer().response_digest());
    assert_golden("response_no_action", &ProviderDecisionV2::NoAction.encode());
    assert_golden("action", &action.encode());
    assert_golden("attempt_failed", &failed_attempt().encode());
    assert_golden("attempt_failed_digest", &failed_attempt().digest());
    assert_golden("attempt_answered", &answered_attempt(1).encode());
    assert_golden("attempt_answered_digest", &answered_attempt(1).digest());
    assert_eq!(ProviderDecisionV2::decode(&answer().encode()), Ok(answer()));
    assert_eq!(AgentActionV2::decode(&action.encode()), Ok(action.clone()));
    assert_eq!(action.fields().driver_tick, 7);
    assert_eq!(choice().entry().topic, Some(8));
    assert_eq!(confidence(2336).get(), 2336);
}

#[test]
fn a_choice_and_its_confidence_are_bounded() {
    assert_eq!(confidence(0).get(), 0);
    assert_eq!(confidence(1 << 20).get(), 1 << 20);
    assert_eq!(
        ModelConfidenceV1::try_from((1 << 20) + 1),
        Err(AgentDecisionError::InvalidConfidence)
    );
    let values = |count| vec![ContentValueV1::Integer(-3); count];
    let entry = |target, reference, count| CatalogueEntryV1 {
        act: act(2, target, reference, values(count)),
        topic: None,
    };
    let named = Some(ContentReferenceV1::Entity(friend()));
    let ranked = Some(ContentReferenceV1::StandIn(0));
    assert!(ModelChoiceV1::try_new(entry(named, named, 4)).is_ok());
    for refused in [
        entry(named, named, 5),
        entry(ranked, None, 0),
        entry(None, ranked, 0),
    ] {
        assert_eq!(
            ModelChoiceV1::try_new(refused),
            Err(AgentDecisionError::InconsistentModelRecord)
        );
    }
    let wait = ModelChoiceV1::try_new(CatalogueEntryV1 {
        act: act(0, None, None, vec![]),
        topic: None,
    })
    .test_ok();
    assert_eq!(
        AgentActionV2::try_new(AgentActionFieldsV2 {
            choice: wait,
            confidence: confidence(1),
            driver_tick: 7,
            catalogue_hash: [0xAA; 32],
            decision_record_hash: [0xAB; 32],
        }),
        Err(AgentDecisionError::InconsistentModelRecord)
    );
}

#[test]
fn local_attempts_have_closed_codes_and_four_ordinals() {
    for (outcome, code, live) in [
        (LocalAttemptOutcomeV1::Answered, 0, None),
        (
            LocalAttemptOutcomeV1::EngineError,
            1,
            Some(DecisionNoActionCodeV1::ProviderUnavailable),
        ),
        (
            LocalAttemptOutcomeV1::OutOfMemory,
            2,
            Some(DecisionNoActionCodeV1::ProviderUnavailable),
        ),
        (
            LocalAttemptOutcomeV1::Late,
            3,
            Some(DecisionNoActionCodeV1::ProviderUnavailable),
        ),
        (
            LocalAttemptOutcomeV1::RefusedByHostCheck,
            4,
            Some(DecisionNoActionCodeV1::ResponseValueInvalid),
        ),
    ] {
        assert_eq!(outcome.code(), code);
        assert_eq!(outcome.live_no_action(), live);
        let attempt = local_attempt(3, outcome, false, None);
        assert_eq!(LocalAttemptRecordV1::decode(&attempt.encode()), Ok(attempt));
    }
    let bytes = failed_attempt().encode();
    for (index, value) in [(2, 4), (3, 5)] {
        let changed = patched(&bytes, &[index], Value::from(value));
        assert_eq!(
            LocalAttemptRecordV1::decode(&changed),
            Err(AgentDecisionError::MalformedWire)
        );
    }
    for (tokens, bucket) in [(1, 0), (2, 1), (3, 2), (4, 2), (5, 3), (u32::MAX, 32)] {
        let tokens = NonZeroU32::new(tokens).unwrap_or(NonZeroU32::MIN);
        assert_eq!(scoring_token_bucket(tokens), bucket, "{tokens}");
    }
}

/// Every reason with its code.
const REASONS: [(ModelNoActionV2, u8); 18] = [
    (provider(DecisionNoActionCodeV1::ProviderUnavailable), 1),
    (provider(DecisionNoActionCodeV1::ProviderTimeout), 2),
    (provider(DecisionNoActionCodeV1::ProviderRejected), 3),
    (provider(DecisionNoActionCodeV1::ProviderRateLimited), 4),
    (provider(DecisionNoActionCodeV1::ProviderNoAction), 5),
    (provider(DecisionNoActionCodeV1::ResponseTooLarge), 6),
    (provider(DecisionNoActionCodeV1::ResponseMalformed), 7),
    (
        provider(DecisionNoActionCodeV1::ResponseVersionUnsupported),
        8,
    ),
    (provider(DecisionNoActionCodeV1::ResponseValueInvalid), 9),
    (ModelNoActionV2::PromptContentInvalid, 10),
    (ModelNoActionV2::GateBlocked, 11),
    (ModelNoActionV2::ConsentChangedBeforeSend, 12),
    (
        ModelNoActionV2::ConsentChangedBeforeCommit {
            consent_position: 5,
        },
        13,
    ),
    (ModelNoActionV2::PromptTooLarge, 14),
    (ModelNoActionV2::PresentationOnly, 15),
    (ModelNoActionV2::ContentCheck, 16),
    (ModelNoActionV2::TargetCap, 17),
    (ModelNoActionV2::ExchangeClosed, 18),
];

const fn provider(code: DecisionNoActionCodeV1) -> ModelNoActionV2 {
    ModelNoActionV2::Provider(code)
}

/// The decision record of a no-action outcome, if one may be made.
fn decision_of(
    reason: ModelNoActionV2,
    reported: bool,
    digest: Option<[u8; 32]>,
) -> Result<DecisionRecordV2, AgentDecisionError> {
    let report = reported.then(|| local(None, vec![]));
    let mut fields = without_response(no_action(reason, report));
    fields.response_digest = digest;
    sent(fields)
}

#[test]
fn every_reason_admits_only_its_provider_and_response_digest() {
    let refused_bytes = Some([0x0C; 32]);
    let rebuilt = Some(ProviderDecisionV2::NoAction.response_digest());
    for (reason, code) in REASONS {
        assert_eq!(reason.code(), code);
        assert_eq!(reason.consent_position(), (code == 13).then_some(5));
        let sent_to_a_provider = [2, 3, 4, 5, 6, 7, 8, 9, 11, 16, 17, 18].contains(&code);
        let may_have_been = [1, 13].contains(&code);
        let decision_may_hold = ![15, 16].contains(&code);
        for reported in [false, true] {
            for digest in [None, refused_bytes, rebuilt] {
                let provider_agrees = may_have_been || reported == sent_to_a_provider;
                let digest_agrees = match code {
                    5 => digest == rebuilt,
                    6 => true,
                    7..=9 => digest.is_some(),
                    _ => digest.is_none(),
                };
                let made = decision_of(reason, reported, digest);
                assert_eq!(
                    made.is_ok(),
                    decision_may_hold && provider_agrees && digest_agrees,
                    "{code} {reported} {digest:?}"
                );
                if let Ok(kept) = made {
                    assert_eq!(DecisionRecordV2::decode(&kept.encode()), Ok(kept));
                }
            }
        }
    }
    let unknown = patched(&golden_bytes("record_closed"), &[9, 1, 1], Value::from(19));
    assert_eq!(
        DecisionRecordV2::decode(&unknown),
        Err(AgentDecisionError::MalformedWire)
    );
    let stray_position = patched(&golden_bytes("record_closed"), &[9, 1, 2], Value::from(812));
    assert!(DecisionRecordV2::decode(&stray_position).is_err());
}

#[test]
fn a_render_result_agrees_with_its_reason() {
    for (reason, code) in REASONS {
        let sent_to_a_provider = [2, 3, 4, 5, 6, 7, 8, 9, 11, 16, 17, 18].contains(&code);
        let may_have_been = [1, 13].contains(&code);
        for reported in [false, true] {
            let mut fields = render_fields();
            fields.result = rendered(
                RenderOutcomeV2::Withheld { reason, made: None },
                reported.then(|| local(None, vec![])),
            );
            let made = sent(fields);
            assert_eq!(
                made.is_ok(),
                may_have_been || reported == sent_to_a_provider,
                "{code} {reported}"
            );
            if let Ok(kept) = made {
                assert_eq!(DecisionRecordV2::decode(&kept.encode()), Ok(kept));
            }
        }
    }
    record_refused(render_fields(), |fields| {
        fields.response_digest = Some([0x0C; 32]);
    });
    record_refused(render_fields(), |fields| {
        fields.result = rendered(words(), None);
    });
    record_refused(render_fields(), |fields| {
        fields.result = rendered(
            words(),
            Some(local(Some([1; 32]), vec![answered_attempt(0)])),
        );
    });
    let one_bucket = patched(&golden_bytes("record_withheld"), &[8, 1, 4], Value::Null);
    assert!(DecisionRecordV2::decode(&one_bucket).is_err());
}

#[test]
fn a_choice_needs_its_digest_provider_and_weight_vector() {
    assert_eq!(chosen().rebuilt_response(), Some(answer()));
    assert_eq!(
        DecisionOutcomeV2::NoAction(ModelNoActionV2::TargetCap).rebuilt_response(),
        None
    );
    record_refused(decision_fields(), |fields| fields.response_digest = None);
    record_refused(decision_fields(), |fields| {
        fields.response_digest = Some([0x0C; 32]);
    });
    record_refused(decision_fields(), |fields| fields.result.provider = None);
    record_refused(decision_fields(), |fields| {
        fields.result = decided(chosen(), Some(local(None, vec![answered_attempt(0)])));
    });
    record_refused(decision_fields(), |fields| {
        fields.result = rendered(words(), Some(hosted(vec![])));
    });
    record_refused(decision_fields(), |fields| {
        fields.result = decided(
            DecisionOutcomeV2::Chosen {
                choice: choice(),
                confidence: confidence(0),
            },
            Some(local(Some([1; 32]), vec![answered_attempt(0)])),
        );
        fields.response_digest = Some(
            ProviderDecisionV2::Answer {
                choice: choice(),
                confidence: confidence(0),
            }
            .response_digest(),
        );
    });
    record_refused(decision_fields(), |fields| {
        fields.result = no_action(
            provider(DecisionNoActionCodeV1::ProviderUnavailable),
            Some(local(Some([1; 32]), vec![])),
        );
        fields.response_digest = None;
    });
    let mut from_a_host = decision_fields();
    from_a_host.result = decided(chosen(), Some(hosted(vec![])));
    let kept = record(from_a_host);
    assert_eq!(DecisionRecordV2::decode(&kept.encode()), Ok(kept));
}

#[test]
fn local_attempts_are_numbered_from_zero_and_at_most_four() {
    let with = |ordinals: &[u8]| {
        let mut fields = decision_fields();
        fields.result = decided(
            chosen(),
            Some(local(
                Some([1; 32]),
                ordinals.iter().copied().map(answered_attempt).collect(),
            )),
        );
        sent(fields)
    };
    assert!(with(&[0, 1, 2, 3]).is_ok());
    for ordinals in [&[1][..], &[0, 0], &[0, 2], &[0, 1, 2, 3, 4]] {
        assert_eq!(
            with(ordinals),
            Err(AgentDecisionError::InconsistentModelRecord),
            "{ordinals:?}"
        );
    }
}

/// A decision, or a render withheld or made, on the local provider.
fn admits_local(outcome: ProviderOutcomeV2, attempts: Vec<LocalAttemptRecordV1>) -> bool {
    let mut fields = match outcome {
        ProviderOutcomeV2::Decision(_) => decision_fields(),
        ProviderOutcomeV2::Render(_) => render_fields(),
    };
    let chosen_digest = golden_digest("weight_vector_digest");
    let weight_vector = (outcome == ProviderOutcomeV2::Decision(chosen())).then_some(chosen_digest);
    if let ProviderOutcomeV2::Decision(DecisionOutcomeV2::NoAction(reason)) = &outcome {
        let refused_bytes = [
            provider(DecisionNoActionCodeV1::ResponseMalformed),
            provider(DecisionNoActionCodeV1::ResponseValueInvalid),
        ]
        .contains(reason);
        fields.response_digest = refused_bytes.then_some([0x0C; 32]);
    }
    fields.result = ProviderResultV2 {
        outcome,
        provider: Some(local(weight_vector, attempts)),
    };
    sent(fields)
        .map(|kept| assert_eq!(DecisionRecordV2::decode(&kept.encode()), Ok(kept)))
        .is_ok()
}

const fn withheld(reason: ModelNoActionV2) -> ProviderOutcomeV2 {
    ProviderOutcomeV2::Render(RenderOutcomeV2::Withheld { reason, made: None })
}

const fn unmade(reason: ModelNoActionV2) -> ProviderOutcomeV2 {
    ProviderOutcomeV2::Decision(DecisionOutcomeV2::NoAction(reason))
}

#[test]
fn a_local_result_is_that_of_its_last_attempt() {
    use LocalAttemptOutcomeV1::{Answered, EngineError, Late, OutOfMemory, RefusedByHostCheck};
    let unavailable = provider(DecisionNoActionCodeV1::ProviderUnavailable);
    let invalid = provider(DecisionNoActionCodeV1::ResponseValueInvalid);
    let choice = ProviderOutcomeV2::Decision(chosen());
    let made = ProviderOutcomeV2::Render(words());
    // For each last outcome: choice, words, reasons 1, 7 and 9, render reason 9.
    for (last, admitted) in [
        (Answered, [true, true, true, true, false, true]),
        (EngineError, [false, false, true, false, false, true]),
        (OutOfMemory, [false, false, true, false, false, true]),
        (Late, [false, false, true, false, false, true]),
        (RefusedByHostCheck, [false, false, false, false, true, true]),
    ] {
        let results = [
            choice.clone(),
            made.clone(),
            unmade(unavailable),
            unmade(provider(DecisionNoActionCodeV1::ResponseMalformed)),
            unmade(invalid),
            withheld(invalid),
        ];
        let attempts = vec![answered_attempt(0), local_attempt(1, last, true, None)];
        assert_eq!(
            results.map(|result| admits_local(result, attempts.clone())),
            admitted,
            "{last:?}"
        );
        assert!(admits_local(unmade(ModelNoActionV2::GateBlocked), attempts));
    }
    assert!(!admits_local(choice, vec![]));
    assert!(!admits_local(made, vec![]));
    assert!(admits_local(unmade(invalid), vec![]));
}

#[test]
fn a_local_result_ran_on_what_its_last_attempt_ran_on() {
    let choice = ProviderOutcomeV2::Decision(chosen());
    let with = |change: fn(&mut LocalAttemptRecordV1)| {
        let mut last = answered_attempt(1);
        change(&mut last);
        admits_local(choice.clone(), vec![failed_attempt(), last])
    };
    assert!(with(|_| ()));
    assert!(with(|last| last.loaded_weights_digest = None));
    assert!(!with(|last| last.loaded_weights_digest = Some([1; 32])));
    assert!(!with(|last| last.mee1_digest = [1; 32]));
    let mut earlier = failed_attempt();
    earlier.mee1_digest = [1; 32];
    assert!(admits_local(choice, vec![earlier, answered_attempt(1)]));
}

#[test]
fn content_records_match_the_golden_vectors() {
    let prompt = prompt();
    let speech = speech();
    assert_golden("prompt_content", &prompt.encode());
    assert_golden("prompt_root", &prompt_digests().root);
    assert_golden("prompt_sections", &prompt_digests().sections.concat());
    assert_golden("speech_content", &speech.encode());
    assert_golden("speech_root", &speech_digests().root);
    assert_golden("speech_sections", &speech_digests().sections.concat());
    assert_eq!(
        PromptContentV1::decode(&prompt.encode(), &rules()),
        Ok(prompt.clone())
    );
    assert_eq!(
        SpeechRenderContentV1::decode(&speech.encode(), &rules()),
        Ok(speech.clone())
    );
    assert_eq!(prompt.sections().state.goals[0].goal, 2);
    assert_eq!(speech.sections().observations.observed.len(), 2);
}

/// The same authorized content, as another Timeline would have gathered it.
fn gathered_elsewhere() -> Sections {
    let mut sections = prompt_sections();
    sections.observations.entities.reverse();
    sections.observations.observed.reverse();
    sections.memory.reverse();
    sections.state.goals.reverse();
    sections.state.relationships.reverse();
    sections.catalogue.reverse();
    sections.acts.reverse();
    sections
}

#[test]
fn equal_content_from_two_timelines_gives_identical_bytes_digests_and_check() {
    let original = prompt();
    let elsewhere = PromptContentV1::try_new(gathered_elsewhere(), &rules()).test_ok();
    let original_check = check(slot(), original.digests(&PROVENANCE_KEY, &SECTION_KEYS));
    let elsewhere_check = check(slot(), elsewhere.digests(&PROVENANCE_KEY, &SECTION_KEYS));
    assert_eq!(original.encode(), elsewhere.encode());
    assert_eq!(original_check.encode(), elsewhere_check.encode());
    assert_eq!(
        original_check.integrity_tag(&PROVENANCE_KEY),
        elsewhere_check.integrity_tag(&PROVENANCE_KEY)
    );
}

#[test]
fn equal_render_content_in_any_arrival_order_gives_identical_bytes() {
    let mut first = speech_sections();
    first
        .memory
        .push(memory_entry(1, vec![ContentValueV1::Code(1)], -1));
    let mut second = first.clone();
    second.observations.entities.reverse();
    second.observations.observed.reverse();
    second.memory.reverse();
    let original = SpeechRenderContentV1::try_new(first, &rules()).test_ok();
    let elsewhere = SpeechRenderContentV1::try_new(second, &rules()).test_ok();
    assert_eq!(original.encode(), elsewhere.encode());
}

#[test]
fn a_change_moves_only_its_section_digest_and_the_root() {
    let mut sections = prompt_sections();
    sections.acts.pop();
    let changed = PromptContentV1::try_new(sections, &rules())
        .test_ok()
        .digests(&PROVENANCE_KEY, &SECTION_KEYS);
    let original = prompt_digests();
    assert_ne!(changed.root, original.root);
    assert_eq!(changed.sections[..4], original.sections[..4]);
    assert_ne!(changed.sections[4], original.sections[4]);
}

#[test]
fn content_in_another_order_on_the_wire_is_rejected() {
    let mut tree = from_cbor(&prompt().encode());
    if let Value::Array(fields) = &mut tree {
        if let Value::Array(memory) = &mut fields[3] {
            memory.reverse();
        }
    }
    assert_eq!(
        PromptContentV1::decode(&to_cbor(&tree), &rules()),
        Err(AgentDecisionError::MalformedWire)
    );
}

#[test]
fn every_tier_configuration_kind_and_refusal_reason_round_trips() {
    for tier in [TierV1::Live, TierV1::Recorded, TierV1::Strict] {
        let mut hosted = input();
        hosted.tier = tier;
        hosted.configuration.kind = ConfigurationKindV1::Hosted;
        assert_eq!(ProviderInputV1::decode(&hosted.encode()), Ok(hosted));
    }
    for reason in [
        ReissueRefusalV1::ConsentChangedAtReissue,
        ReissueRefusalV1::ContentUnavailable,
        ReissueRefusalV1::ContentChangedAtReissue,
        ReissueRefusalV1::StrictTierNoWords,
        ReissueRefusalV1::PromptTooLarge,
    ] {
        let refused = refusal(render_slot(), reason).test_ok();
        assert_eq!(
            RequestIssuedRecordV1::decode(&refused.encode()),
            Ok(refused)
        );
    }
}

#[test]
fn unknown_codes_are_rejected() {
    let cases: [(Recode, Vec<u8>, usize, u8); 8] = [
        (recode_slot, slot().encode(), 2, 2),
        (recode_input, input().encode(), 7, 2),
        (recode_input, input().encode(), 9, 3),
        (recode_check, decision_check().encode(), 6, 2),
        (recode_issued, golden_bytes("issued_refused"), 5, 0),
        (recode_issued, golden_bytes("issued_refused_prompt"), 5, 6),
        (recode_issued, golden_bytes("issued_render_reissue"), 2, 5),
        (recode_record, golden_bytes("record_decision"), 2, 5),
    ];
    for (recode, bytes, index, code) in cases {
        let unknown = patched(&bytes, &[index], Value::from(code));
        assert!(recode(&unknown).is_err(), "{index} {code}");
    }
}

#[test]
fn a_request_binds_only_the_input_both_of_its_digests_name() {
    assert!(request_v2().binds(&input()));
    let mut other_input = input();
    other_input.phase = 3;
    assert!(!request_v2().binds(&other_input));
    let mut other_request = request_v2();
    other_request.request = request_v1(43);
    assert!(!other_request.binds(&input()));
}

#[test]
fn an_issued_request_must_agree_with_its_check() {
    let changes: [fn(&mut IssuedRequestV1); 6] = [
        |body| body.check.slot = render_slot(),
        |body| body.input = None,
        |body| body.check.slot.tick = 8,
        |body| body.check.content.root = [0; 32],
        |body| body.check.seed_draw = 1,
        |body| body.check.closure.digest = [0; 32],
    ];
    for change in changes {
        let mut body = issued_decision();
        change(&mut body);
        assert_eq!(
            issued(body),
            Err(AgentDecisionError::InconsistentModelRecord)
        );
    }
}

#[test]
fn only_a_render_can_be_refused_for_want_of_words() {
    assert_eq!(
        refusal(slot(), ReissueRefusalV1::StrictTierNoWords),
        Err(AgentDecisionError::InconsistentModelRecord)
    );
    assert!(refusal(slot(), ReissueRefusalV1::ContentUnavailable).is_ok());
}

fn record_refused(mut fields: DecisionRecordFieldsV2, change: fn(&mut DecisionRecordFieldsV2)) {
    change(&mut fields);
    assert_eq!(
        sent(fields),
        Err(AgentDecisionError::InconsistentModelRecord)
    );
}

#[test]
fn a_decision_record_must_agree_with_its_request_and_slot() {
    record_refused(decision_fields(), |fields| fields.slot = render_slot());
    record_refused(decision_fields(), |fields| fields.slot.tick = 8);
    record_refused(render_fields(), |fields| fields.slot = slot());
    record_refused(decision_fields(), |fields| {
        let mut other = input();
        other.phase = 3;
        fields.request = ProviderRequestV2::Decision {
            request: Box::new(request_v2()),
            input: Box::new(other),
        };
    });
}

/// A render record of a hosted provider with these attempts.
fn hosted_render(attempts: Vec<EmbeddedRecordV1>) -> DecisionRecordFieldsV2 {
    let mut fields = render_fields();
    fields.result = rendered(words(), Some(hosted(attempts)));
    fields
}

#[test]
fn hosted_attempts_are_bounded() {
    let largest = record(hosted_render(vec![sized(256); 4]));
    assert_eq!(DecisionRecordV2::decode(&largest.encode()), Ok(largest));

    record_refused(hosted_render(vec![sized(257)]), |_| {});
    record_refused(hosted_render(vec![hosted_attempt(); 5]), |_| {});
}

#[test]
fn an_embedded_record_is_one_bounded_canonical_array() {
    assert_eq!(sized(2048).as_bytes().len(), 2048);
    let flags = embedded(vec![Value::Bool(true), Value::Bool(false)]);
    assert_eq!(flags.as_bytes(), [0x82, 0xf5, 0xf4]);
    assert_eq!(embedded(vec![Value::Null]).as_bytes(), [0x81, 0xf6]);
    let refused = [
        embedded_bytes(2049),
        vec![0x00],
        vec![0x81, 0x18, 0x01],
        vec![0x9f, 0x00, 0xff],
        vec![0x81, 0xf9, 0x3c, 0x00],
        vec![0x81, 0xa0],
        vec![0x81, 0xc6, 0x00],
    ];
    for bytes in refused {
        assert_eq!(
            EmbeddedRecordV1::try_from(bytes.clone()),
            Err(AgentDecisionError::MalformedWire),
            "{bytes:02x?}"
        );
    }
}

/// `depth` arrays, each but the innermost holding the next.
fn nested(depth: usize) -> Vec<u8> {
    let mut bytes = vec![0x81; depth - 1];
    bytes.push(0x80);
    bytes
}

#[test]
fn an_embedded_record_is_no_deeper_than_its_decision_record_can_hold() {
    let deepest = EmbeddedRecordV1::try_from(nested(16)).test_ok();
    assert_eq!(
        EmbeddedRecordV1::try_from(nested(17)),
        Err(AgentDecisionError::MalformedWire)
    );
    let mut fields = hosted_render(vec![deepest.clone()]);
    fields.request = ProviderRequestV2::Render {
        request: deepest,
        request_hash: [8; 32],
    };
    let kept = record(fields);
    assert_eq!(DecisionRecordV2::decode(&kept.encode()), Ok(kept));
}

/// A request whose strings and integers are as long as they can be.
fn longest_request() -> AgentDecisionRequestV2 {
    let provenance = AgentProviderProvenanceV1::try_new(
        PluginId::from_ulid(Ulid::from(span(0x20))),
        "1".repeat(32),
        [0xBB; 32],
        "p".repeat(64),
        "v".repeat(64),
        [0xCC; 32],
    )
    .test_ok();
    AgentDecisionRequestV2 {
        request: AgentDecisionRequestV1::new(
            TimelineId::from_ulid(Ulid::from(span(0x00))),
            u64::MAX,
            resident(),
            u64::MAX,
            [0xAA; 32],
            provenance,
        ),
        provider_input_digest: [0xDD; 32],
    }
}

#[test]
fn a_decision_record_holds_the_longest_request() {
    let mut request = longest_request();
    let mut bound = input();
    bound.request_v1_digest = request.request.hash().test_ok();
    request.provider_input_digest = bound.digest();
    assert!(request.encode().len() <= 2048);
    let mut fields = decision_fields();
    fields.request = ProviderRequestV2::Decision {
        request: Box::new(request),
        input: Box::new(bound),
    };
    let kept = record(fields);
    let bytes = kept.encode();
    assert_eq!(DecisionRecordV2::decode(&bytes), Ok(kept));
    // One byte more than the longest provider version the request allows.
    assert_eq!(
        DecisionRecordV2::decode(&lengthened(&bytes, &[3, 11])),
        Err(AgentDecisionError::MalformedWire)
    );
}

/// No valid fixed-field record reaches its decoder's limit, so the largest
/// ones are read.
#[test]
fn the_largest_fixed_field_records_are_decoded() {
    let mut widest = slot();
    widest.tick = u64::MAX;
    widest.ordinal = u16::MAX;
    let mut bound = input();
    bound.slot = widest;
    bound.phase = u64::MAX;
    bound.seed_draw = u64::MAX;
    let mut compared = decision_check();
    compared.slot = widest;
    compared.seed_draw = u64::MAX;
    let mut body = issued_decision();
    body.input = Some(bound.clone());
    body.check = compared.clone();
    body.parent = Some([0xEE; 32]);
    let sent = issued(body).test_ok();
    let mut fields = hosted_render(vec![sized(256); 4]);
    fields.request = ProviderRequestV2::Render {
        request: sized(2048),
        request_hash: [8; 32],
    };
    fields.reissued_in_place = true;
    fields.slot.tick = u64::MAX;
    let kept = record(fields);

    assert_eq!(ReplaySlotV1::decode(&widest.encode()), Ok(widest));
    assert_eq!(ProviderInputV1::decode(&bound.encode()), Ok(bound));
    assert_eq!(
        AgentDecisionRequestV2::decode(&longest_request().encode()),
        Ok(longest_request())
    );
    assert_eq!(ReplayCheckV1::decode(&compared.encode()), Ok(compared));
    assert_eq!(RequestIssuedRecordV1::decode(&sent.encode()), Ok(sent));
    assert_eq!(DecisionRecordV2::decode(&kept.encode()), Ok(kept));
}

/// Content that lists only its resident.
fn bare_sections() -> Sections {
    Sections {
        observations: ContentObservationsV1 {
            entities: vec![named(resident(), 1, "Ada")],
            observed: vec![],
        },
        memory: vec![],
        state: ResidentStateV1 {
            resident: resident(),
            phase: 0,
            goals: vec![],
            relationships: vec![],
        },
        catalogue: vec![],
        acts: vec![],
    }
}

fn accepts(sections: Sections) -> bool {
    PromptContentV1::try_new(sections, &rules()).is_ok()
}

fn accepts_entities(entities: Vec<EntityEntryV1>) -> bool {
    let mut sections = bare_sections();
    sections.observations.entities = entities;
    accepts(sections)
}

fn stand_ins(count: u16) -> Vec<EntityEntryV1> {
    let persons = (1..=count).map(|rank| stand_in(rank, 1));
    std::iter::once(named(resident(), 1, "Ada"))
        .chain(persons)
        .collect()
}

#[test]
fn the_entity_table_is_closed_and_ranked() {
    let ada = || named(resident(), 1, "Ada");
    assert!(accepts(bare_sections()));
    assert!(!accepts_entities(vec![named(resident(), 9, "Ada")]));
    assert!(!accepts_entities(vec![ada(), named(stranger(), 1, "Eve")]));
    assert!(!accepts_entities(vec![ada(), ada()]));
    assert!(!accepts_entities(vec![ada(), stand_in(2, 1)]));
    assert!(!accepts_entities(vec![
        ada(),
        stand_in(1, 1),
        stand_in(1, 1)
    ]));
    assert!(!accepts_entities(vec![
        ada(),
        stand_in(1, 1),
        stand_in(2, 0)
    ]));
    assert!(accepts_entities(stand_ins(1024)));
    assert!(!accepts_entities(stand_ins(1025)));
}

#[test]
fn an_unknown_code_in_content_is_refused() {
    let changes: [fn(&mut Sections); 5] = [
        |sections| {
            sections.observations.observed = vec![ObservedItemV1::Fact {
                tick: 1,
                entity: resident(),
                kind: 9,
                value: ContentValueV1::Code(0),
            }];
        },
        |sections| {
            let unknown = act(9, None, None, vec![]);
            sections.observations.observed = vec![silent(1, resident(), unknown)];
        },
        |sections| {
            sections.catalogue = vec![CatalogueEntryV1 {
                act: act(9, None, None, vec![]),
                topic: None,
            }];
        },
        |sections| sections.acts = vec![past(1, act(9, None, None, vec![]))],
        |sections| sections.memory = vec![memory_entry(9, vec![], 0)],
    ];
    for change in changes {
        let mut sections = bare_sections();
        change(&mut sections);
        assert!(!accepts(sections));
    }
}

#[test]
fn stand_ins_are_allowed_only_where_the_schema_says() {
    let ranked = || act(1, Some(ContentReferenceV1::StandIn(1)), None, vec![]);
    let unnamed = || act(1, None, Some(ContentReferenceV1::StandIn(0)), vec![]);
    let changes: [fn(&mut Sections, ContentActV1); 2] = [
        |sections, act| sections.observations.observed = vec![silent(1, resident(), act)],
        |sections, act| sections.catalogue = vec![CatalogueEntryV1 { act, topic: None }],
    ];
    for change in changes {
        let mut sections = bare_sections();
        change(&mut sections, unnamed());
        assert!(!accepts(sections));
    }
    let mut earlier = bare_sections();
    earlier.observations.entities = stand_ins(1);
    earlier.acts = vec![past(1, ranked())];
    assert!(!accepts(earlier));
}

#[test]
fn content_names_only_the_entities_of_its_table() {
    let changes: [fn(&mut Sections); 3] = [
        |sections| sections.state.resident = stranger(),
        |sections| sections.state.relationships = vec![held(friend(), 0, 0, 0)],
        |sections| {
            let value = ContentValueV1::Entity(stranger());
            sections.memory = vec![memory_entry(1, vec![value], 0)];
        },
    ];
    for change in changes {
        let mut sections = bare_sections();
        change(&mut sections);
        assert!(!accepts(sections));
    }
}

#[test]
fn state_and_catalogue_name_each_thing_once() {
    let changes: [fn(&mut Sections); 3] = [
        |sections| sections.state.goals = vec![goal(2, 1), goal(2, 5)],
        |sections| {
            sections.state.relationships =
                vec![held(resident(), 1, 0, 0), held(resident(), 2, 0, 0)];
        },
        |sections| {
            let entry = CatalogueEntryV1 {
                act: act(1, None, None, vec![]),
                topic: Some(8),
            };
            sections.catalogue = vec![entry.clone(), entry];
        },
    ];
    for change in changes {
        let mut sections = bare_sections();
        change(&mut sections);
        assert!(!accepts(sections));
    }
    assert!(!accepts_render(|sections| sections.catalogue.topic = 9));
}

#[test]
fn memory_holds_no_boolean() {
    let flagged = |kind| {
        let values = vec![ContentValueV1::Code(1), ContentValueV1::Boolean(true)];
        vec![memory_entry(kind, values, 0)]
    };
    let mut sections = bare_sections();
    sections.memory = flagged(1);
    assert!(!accepts(sections));
    assert!(!accepts_render(|sections| sections.memory = flagged(2)));
}

fn utterances(count: u64) -> Vec<ObservedItemV1> {
    let said = (0..count).map(|tick| heard(tick, resident(), act(1, None, None, vec![]), "hi"));
    said.collect()
}

#[test]
fn utterances_are_bounded_and_silent_acts_do_not_count() {
    let mut most = bare_sections();
    most.observations.observed = utterances(16);
    let quiet = silent(99, resident(), act(1, None, None, vec![]));
    most.observations.observed.push(quiet);
    assert!(accepts(most));
    let mut over = bare_sections();
    over.observations.observed = utterances(17);
    assert!(!accepts(over));
}

fn accepts_render(change: impl FnOnce(&mut SpeechRenderSectionsV1)) -> bool {
    let mut sections = speech_sections();
    change(&mut sections);
    SpeechRenderContentV1::try_new(sections, &rules()).is_ok()
}

#[test]
fn render_content_holds_eight_utterances_with_their_words() {
    assert!(accepts_render(|sections| {
        sections.observations.observed = utterances(8);
    }));
    assert!(!accepts_render(|sections| {
        sections.observations.observed = utterances(9);
    }));
    assert!(!accepts_render(|sections| {
        let quiet = silent(1, resident(), act(1, None, None, vec![]));
        sections.observations.observed.push(quiet);
    }));
    assert!(!accepts_render(|sections| {
        sections.memory = vec![memory_entry(9, vec![], 0)];
    }));
}

#[test]
fn the_rendered_act_names_stand_ins_by_their_rank() {
    let targets = |rank| {
        move |sections: &mut SpeechRenderSectionsV1| {
            sections.act.act.target = Some(ContentReferenceV1::StandIn(rank));
        }
    };
    // Rank 0 is a person who is not present at the request Tick.
    assert!(accepts_render(targets(0)));
    assert!(accepts_render(|sections| {
        sections.act.act.reference = Some(ContentReferenceV1::StandIn(0));
    }));
    assert!(!accepts_render(targets(4)));
    assert!(!accepts_render(|sections| sections.act.act.kind = 9));
    // Ranks 2 and 3 share a kind, so the one the act names comes first.
    assert!(accepts_render(targets(2)));
    assert!(!accepts_render(targets(3)));
    assert!(!accepts_render(|sections| {
        sections.act.act.reference = sections.act.act.target;
        sections.act.act.target = Some(ContentReferenceV1::StandIn(3));
    }));
}

fn named_at_length(length: usize) -> Sections {
    let mut sections = bare_sections();
    let name = "a".repeat(length);
    sections.observations.entities = vec![named(resident(), 1, &name)];
    sections
}

/// The record with one byte added to the text at `path`.
fn lengthened(bytes: &[u8], path: &[usize]) -> Vec<u8> {
    let mut tree = from_cbor(bytes);
    let mut node = &mut tree;
    for &index in path {
        node = match node {
            Value::Array(items) => &mut items[index],
            other => other,
        };
    }
    if let Value::Text(text) = node {
        text.push('a');
    }
    to_cbor(&tree)
}

#[test]
fn decision_content_is_bounded_at_65536_bytes() {
    let base = PromptContentV1::try_new(named_at_length(1000), &rules())
        .test_ok()
        .encode()
        .len();
    let longest = 1000 + 65_536 - base;
    let largest = PromptContentV1::try_new(named_at_length(longest), &rules()).test_ok();
    let bytes = largest.encode();
    assert_eq!(bytes.len(), 65_536);
    assert!(!accepts(named_at_length(longest + 1)));
    assert_eq!(PromptContentV1::decode(&bytes, &rules()), Ok(largest));
    assert_eq!(
        PromptContentV1::decode(&lengthened(&bytes, &[2, 0, 0, 2]), &rules()),
        Err(AgentDecisionError::MalformedWire)
    );
}

#[test]
fn render_content_is_bounded_at_16384_bytes() {
    let template = |length: usize| {
        move |sections: &mut SpeechRenderSectionsV1| {
            sections.catalogue.template_id = "a".repeat(length);
        }
    };
    let sized_render = |length: usize| {
        let mut sections = speech_sections();
        template(length)(&mut sections);
        SpeechRenderContentV1::try_new(sections, &rules()).test_ok()
    };
    let longest = 1000 + 16_384 - sized_render(1000).encode().len();
    let largest = sized_render(longest);
    let bytes = largest.encode();
    assert_eq!(bytes.len(), 16_384);
    assert!(!accepts_render(template(longest + 1)));
    assert_eq!(SpeechRenderContentV1::decode(&bytes, &rules()), Ok(largest));
    assert_eq!(
        SpeechRenderContentV1::decode(&lengthened(&bytes, &[5, 1]), &rules()),
        Err(AgentDecisionError::MalformedWire)
    );
}
