//! The pinned model's records, sampling, digest framings and resident state.

include!("model_provider_support/shared.rs");

use ciborium::value::Value;
use pos_core::ids::{EntityId, TimelineId};
use pos_core::{
    CanonicalBytes, Hash, ObservationArtifactV1, ObservationRecordDraftV1, ObservationRecordV1,
    ObservationSnapshotDraftV1, ObservationSnapshotV1, ObservationStatusV1, PluginId,
    PrincipalRefV1, Seq,
};
use pos_plugin_agent::protocol::closure::{
    ComponentVersionV1, ComputeStackV1, GpuV1, InferenceEngineV1, KernelModeV1,
    ModelArtifactClosureFieldsV1, ModelArtifactClosureV1, ModelExecutionEnvironmentFieldsV1,
    ModelExecutionEnvironmentV1, ProcessorV1, PromptTemplateV1, QuantizationV1, ScoringGrammarV1,
    SizedDigestV1, WeightFileV1,
};
use pos_plugin_agent::protocol::content::{ContentValueV1, GoalV1};
use pos_plugin_agent::protocol::framing::{
    consent_answers_record_id, loaded_weights_digest, observation_digest, prompt_digest,
    prompt_render_digest, resident_goal_rank, state_digest, CatalogueBindingV1, ConsentAnswerV1,
    ConsentAnswersV1, ConsentModalityV1, CONSENT_ANSWERS_RECORD_TYPE,
};
use pos_plugin_agent::protocol::model::{
    ConfigurationKindV1, ContentDigestsV1, ModelConfigurationV1, ProviderInputV1, ReplayCheckV1,
    ReplaySlotV1, RequestKindV1, TierV1,
};
use pos_plugin_agent::protocol::sampling::{
    exponential_table_digest, step_weights_v1, weight_vector_digest, ChoiceChainV1,
    DecodingParametersV1,
};
use pos_plugin_agent::protocol::state::{
    MemoryKeyV1, ResidentStateEventFieldsV1, ResidentStateEventV1, StateMemoryV1,
    StateRecordFieldsV1, StateRecordV1, StateRelationshipV1,
};
use pos_plugin_agent::protocol::AgentDecisionError;
use std::collections::BTreeSet;
use ulid::Ulid;

const PROVENANCE_KEY: [u8; 32] = [0x0B; 32];
const SEED_DRAW: u64 = 0xFEDC_BA98_7654_3210;
const ONE: u32 = 1 << 20;
const SCORES: [f32; 4] = [-0.5, -1.5, -1.5, -3.0];
const ACT: [u32; 4] = [576_813, 212_207, 212_207, 47_349];
const TARGET: [u32; 2] = [893_332, 155_244];
const TOPIC: [u32; 3] = [349_526, 349_525, 349_525];
const REFUSED: AgentDecisionError = AgentDecisionError::InconsistentModelRecord;

const fn file(size: u64, byte: u8) -> SizedDigestV1 {
    SizedDigestV1 {
        size,
        digest: [byte; 32],
    }
}

fn weight_file(name: &str, size: u64, byte: u8) -> WeightFileV1 {
    WeightFileV1 {
        name: name.to_owned(),
        file: file(size, byte),
    }
}

const fn sampled(temperature_milli: u32, top_k: u16) -> DecodingParametersV1 {
    DecodingParametersV1 {
        temperature_milli,
        top_k,
    }
}

fn closure_fields() -> ModelArtifactClosureFieldsV1 {
    ModelArtifactClosureFieldsV1 {
        model_name: "open-model".to_owned(),
        model_version: "1.0".to_owned(),
        weights: vec![
            weight_file("model-00001-of-00002.safetensors", 4_000_000_000, 0x61),
            weight_file("model-00002-of-00002.safetensors", 1_500_000_000, 0x62),
        ],
        tokenizer: file(2_000_000, 0x63),
        prompt_template: PromptTemplateV1 {
            id: "decision".to_owned(),
            version: 1,
            file: file(4096, 0x64),
            prompt_token_bound: 8192,
            catalogue_token_bound: 4096,
        },
        scoring_grammar: ScoringGrammarV1 {
            file: file(8192, 0x65),
            label_count: 256,
        },
        engine: InferenceEngineV1 {
            name: "engine".to_owned(),
            version: "0.9.1".to_owned(),
            file: file(90_000_000, 0x66),
        },
        adapter: file(30_000, 0x67),
        quantization: QuantizationV1 {
            scheme: "q4".to_owned(),
            file: Some(file(1024, 0x68)),
        },
        decoding: sampled(1000, 0),
        licences: vec![file(11_000, 0x69)],
        notices: file(500, 0x6A),
        sbom: file(70_000, 0x6B),
    }
}

fn closure(fields: ModelArtifactClosureFieldsV1) -> ModelArtifactClosureV1 {
    ModelArtifactClosureV1::try_new(fields).test_ok()
}

#[test]
fn the_model_closure_matches_its_golden_vector() {
    let pinned = closure(closure_fields());
    assert_golden("closure", &pinned.encode());
    assert_golden("closure_digest", &pinned.digest());
    assert_eq!(pinned.fields(), &closure_fields());
    assert_eq!(
        ModelArtifactClosureV1::decode(&golden_bytes("closure")),
        Ok(pinned)
    );
}

type ClosureChange = fn(&mut ModelArtifactClosureFieldsV1);

fn numbered_weights(count: u16, name_length: usize) -> Vec<WeightFileV1> {
    (0..count)
        .map(|index| weight_file(&format!("{index:0name_length$}"), u64::MAX, 0x61))
        .collect()
}

#[test]
fn a_model_closure_holds_every_bound() {
    let accepted: [ClosureChange; 6] = [
        |fields| fields.model_name = " ~".repeat(32),
        |fields| fields.weights = numbered_weights(128, 128),
        |fields| fields.prompt_template.catalogue_token_bound = 8192,
        |fields| fields.licences = vec![file(1, 1); 8],
        |fields| fields.quantization.file = None,
        |fields| fields.decoding = sampled(0, 40),
    ];
    for change in accepted {
        let mut fields = closure_fields();
        change(&mut fields);
        let pinned = closure(fields);
        assert_eq!(ModelArtifactClosureV1::decode(&pinned.encode()), Ok(pinned));
    }
    let refused: [ClosureChange; 18] = [
        |fields| fields.model_name = String::new(),
        |fields| fields.model_version = "v".repeat(65),
        |fields| fields.engine.name = "\u{e9}".to_owned(),
        |fields| fields.engine.version = "\u{7f}".to_owned(),
        |fields| fields.quantization.scheme = "\u{1f}".to_owned(),
        |fields| fields.weights.clear(),
        |fields| fields.weights = numbered_weights(129, 3),
        |fields| fields.weights = numbered_weights(1, 129),
        |fields| fields.weights[0].name = String::new(),
        |fields| fields.weights.reverse(),
        |fields| fields.weights[1].name = fields.weights[0].name.clone(),
        |fields| fields.prompt_template.id = String::new(),
        |fields| fields.prompt_template.catalogue_token_bound = 0,
        |fields| fields.prompt_template.catalogue_token_bound = 8193,
        |fields| fields.prompt_template.prompt_token_bound = 0,
        |fields| fields.scoring_grammar.label_count = 255,
        |fields| fields.licences.clear(),
        |fields| fields.licences = vec![file(1, 1); 9],
    ];
    for (index, change) in refused.into_iter().enumerate() {
        let mut fields = closure_fields();
        change(&mut fields);
        assert_eq!(
            ModelArtifactClosureV1::try_new(fields),
            Err(REFUSED),
            "{index}"
        );
    }
}

#[test]
fn a_model_closure_refuses_other_constants() {
    let bytes = golden_bytes("closure");
    let mut changes: Vec<(Vec<usize>, Value)> = (0..5)
        .map(|flag| (vec![12, flag], Value::Bool(true)))
        .collect();
    changes.extend([
        (vec![0], Value::Bytes(b"MAC2".to_vec())),
        (vec![10, 0], Value::from(2)),
        (vec![10, 3], Value::Bytes(vec![0; 32])),
        (vec![11, 2], Value::from(0)),
        (vec![11, 0], Value::from(0)),
    ]);
    for (path, value) in changes {
        let other = patched(&bytes, &path, value);
        assert!(ModelArtifactClosureV1::decode(&other).is_err(), "{path:?}");
    }
    assert_eq!(
        ModelArtifactClosureV1::decode(&vec![0; 32_769]),
        Err(AgentDecisionError::MalformedWire)
    );
}

fn component(name: &str, version: &str) -> ComponentVersionV1 {
    ComponentVersionV1 {
        name: name.to_owned(),
        version: version.to_owned(),
    }
}

fn gpu(model: &str, count: u16) -> GpuV1 {
    GpuV1 {
        vendor: "NVIDIA".to_owned(),
        model: model.to_owned(),
        count,
        driver_version: "550.54.15".to_owned(),
    }
}

fn cpu_environment() -> ModelExecutionEnvironmentFieldsV1 {
    ModelExecutionEnvironmentFieldsV1 {
        gpus: vec![],
        compute: ComputeStackV1::Absent,
        libraries: vec![component("libc", "2.39")],
        processor: ProcessorV1 {
            vendor: "GenuineIntel".to_owned(),
            model: "Xeon 8480+".to_owned(),
            instruction_sets: vec!["avx2".to_owned(), "avx512f".to_owned()],
        },
        firmware: vec![component("bios", "1.4.2")],
        microcode: "0x2b000603".to_owned(),
        threads: 1,
        kernel: KernelModeV1::SingleRequest,
    }
}

fn gpu_environment() -> ModelExecutionEnvironmentFieldsV1 {
    ModelExecutionEnvironmentFieldsV1 {
        gpus: vec![gpu("H100", 2), gpu("L40S", 1)],
        compute: ComputeStackV1::Cuda("12.4".to_owned()),
        libraries: vec![component("libc", "2.39"), component("cudnn", "9.1")],
        processor: ProcessorV1 {
            vendor: "AuthenticAMD".to_owned(),
            model: "EPYC 9654".to_owned(),
            instruction_sets: vec!["avx2".to_owned()],
        },
        firmware: vec![
            component("gsp", "550.54.15"),
            component("vbios", "96.00.74"),
        ],
        microcode: "0x0a101144".to_owned(),
        threads: 32,
        kernel: KernelModeV1::BatchInvariant("deterministic-v2".to_owned()),
    }
}

#[test]
fn execution_environments_match_their_golden_vectors() {
    for (name, digest, fields) in [
        (
            "environment_cpu",
            "environment_cpu_digest",
            cpu_environment(),
        ),
        (
            "environment_gpu",
            "environment_gpu_digest",
            gpu_environment(),
        ),
    ] {
        let measured = ModelExecutionEnvironmentV1::try_new(fields.clone()).test_ok();
        assert_golden(name, &measured.encode());
        assert_golden(digest, &measured.digest());
        assert_eq!(measured.fields(), &fields);
        assert_eq!(
            ModelExecutionEnvironmentV1::decode(&golden_bytes(name)),
            Ok(measured)
        );
    }
}

type EnvironmentChange = fn(&mut ModelExecutionEnvironmentFieldsV1);

fn components(count: u8, length: usize) -> Vec<ComponentVersionV1> {
    (0..count)
        .map(|index| component(&format!("{index:0length$}"), "1"))
        .collect()
}

fn gpus(count: u16) -> Vec<GpuV1> {
    (0..count)
        .map(|index| gpu(&format!("{index:02}"), 1))
        .collect()
}

fn instruction_sets(count: u8) -> Vec<String> {
    (0..count).map(|index| format!("{index:02}")).collect()
}

#[test]
fn an_execution_environment_holds_every_bound() {
    let accepted: [EnvironmentChange; 5] = [
        |fields| fields.compute = ComputeStackV1::Rocm("6.1".to_owned()),
        |fields| fields.gpus = gpus(16),
        |fields| fields.libraries = components(32, 2),
        |fields| fields.firmware = components(16, 2),
        |fields| fields.processor.instruction_sets = instruction_sets(32),
    ];
    for change in accepted {
        let mut fields = cpu_environment();
        change(&mut fields);
        let measured = ModelExecutionEnvironmentV1::try_new(fields).test_ok();
        assert_eq!(
            ModelExecutionEnvironmentV1::decode(&measured.encode()),
            Ok(measured)
        );
    }
    let refused: [EnvironmentChange; 22] = [
        |fields| fields.threads = 0,
        |fields| fields.microcode = String::new(),
        |fields| fields.compute = ComputeStackV1::Cuda(String::new()),
        |fields| fields.kernel = KernelModeV1::BatchInvariant(String::new()),
        |fields| fields.gpus = vec![gpu("H100", 0)],
        |fields| fields.gpus = vec![gpu("", 1)],
        |fields| fields.gpus = gpus(17),
        |fields| fields.gpus = vec![gpu("L40S", 1), gpu("H100", 2)],
        // Ascending as names but not as encoded elements.
        |fields| fields.libraries = vec![component("cudnn", "9.1"), component("libc", "2.39")],
        |fields| fields.libraries = components(33, 2),
        |fields| fields.libraries = vec![component("libc", "2.39"); 2],
        |fields| fields.libraries = vec![component("libc", "")],
        |fields| fields.libraries = vec![component("", "1")],
        |fields| fields.processor.vendor = String::new(),
        |fields| fields.processor.model = String::new(),
        |fields| fields.processor.instruction_sets.clear(),
        |fields| fields.processor.instruction_sets = instruction_sets(33),
        |fields| fields.processor.instruction_sets.reverse(),
        |fields| fields.processor.instruction_sets = vec![String::new()],
        |fields| fields.firmware = components(17, 2),
        |fields| fields.firmware.push(component("a", "1")),
        |fields| {
            fields.gpus = gpus(16)
                .into_iter()
                .map(|mut gpu| {
                    gpu.vendor = "v".repeat(64);
                    gpu.driver_version = "d".repeat(64);
                    gpu
                })
                .collect();
            fields.libraries = components(32, 64);
        },
    ];
    for (index, change) in refused.into_iter().enumerate() {
        let mut fields = cpu_environment();
        change(&mut fields);
        assert_eq!(
            ModelExecutionEnvironmentV1::try_new(fields),
            Err(REFUSED),
            "{index}"
        );
    }
}

#[test]
fn an_execution_environment_refuses_unknown_kinds_and_modes() {
    let bytes = golden_bytes("environment_gpu");
    for (path, value) in [
        (&[3, 0][..], Value::from(0)),
        (&[3, 0][..], Value::from(3)),
        (&[3, 1][..], Value::Null),
        (&[9, 0][..], Value::from(0)),
        (&[9, 0][..], Value::from(2)),
        (&[9, 1][..], Value::Null),
        (&[0][..], Value::Bytes(b"MEE2".to_vec())),
    ] {
        let changed = patched(&bytes, path, value);
        assert!(
            ModelExecutionEnvironmentV1::decode(&changed).is_err(),
            "{path:?}"
        );
    }
    assert_eq!(
        ModelExecutionEnvironmentV1::decode(&vec![0; 4097]),
        Err(AgentDecisionError::MalformedWire)
    );
}

fn weights(scores: &[f32], decoding: DecodingParametersV1) -> Vec<u32> {
    step_weights_v1(scores, decoding).test_ok()
}

#[test]
fn scores_become_the_pinned_weights() {
    assert_eq!(weights(&SCORES, sampled(1000, 0)), ACT);
    assert_eq!(weights(&SCORES, sampled(1000, 2)), [766_561, 282_015, 0, 0]);
    assert_eq!(weights(&SCORES, sampled(1000, 9)), ACT);
    assert_eq!(
        weights(&SCORES, sampled(500, 0)),
        [820_847, 111_099, 111_099, 5_531]
    );
    assert_eq!(weights(&SCORES, sampled(0, 0)), [ONE, 0, 0, 0]);
    assert_eq!(weights(&SCORES, sampled(1000, 1)), [ONE, 0, 0, 0]);
    assert_eq!(weights(&[-0.25, -2.0], sampled(1000, 0)), TARGET);
    assert_eq!(weights(&[-1.0, -1.0, -1.0], sampled(1000, 0)), TOPIC);
    assert_eq!(weights(&[-1.0; 256], sampled(1000, 0)), [4096; 256]);
}

#[test]
fn scores_nearer_zero_than_one_half_keep_their_fixed_point_value() {
    let made = weights(&[-0.01, -0.1, -0.125, -1.5], sampled(100, 0));
    let bytes: Vec<u8> = made
        .iter()
        .flat_map(|weight| weight.to_be_bytes())
        .collect();
    assert_golden("weights_of_small_scores", &bytes);
}

#[test]
fn extreme_scores_are_converted_exactly() {
    let half = [ONE / 2, ONE / 2];
    let smallest = f32::from_bits(0x8000_0001);
    assert_eq!(weights(&[-0.0, 0.0], sampled(1000, 0)), half);
    assert_eq!(weights(&[smallest, 0.0], sampled(0, 0)), [0, ONE]);
    assert_eq!(
        weights(&[0.0, f32::NEG_INFINITY], sampled(u32::MAX, 0)),
        weights(&[0.0, -128.0], sampled(u32::MAX, 0))
    );
    assert_eq!(
        weights(&[0.0, f32::NEG_INFINITY], sampled(1000, 0)),
        [ONE, 0]
    );
    assert_eq!(weights(&[-200.0, -128.0], sampled(1000, 0)), half);
    for refused in [
        &[][..],
        &[-1.0; 257][..],
        &[f32::NAN][..],
        &[0.5][..],
        &[-1.0, f32::INFINITY][..],
    ] {
        assert_eq!(
            step_weights_v1(refused, sampled(1000, 0)),
            Err(AgentDecisionError::InvalidChoiceStep),
            "{refused:?}"
        );
    }
}

/// The entry each step takes, then the confidence.
fn chain(draw: u64, steps: &[&[u32]]) -> (Vec<usize>, u32) {
    let mut chain = ChoiceChainV1::new(draw);
    let chosen = steps
        .iter()
        .map(|weights| chain.step(weights).test_ok())
        .collect();
    (chosen, chain.confidence().get())
}

#[test]
fn one_draw_chains_through_the_steps() {
    assert_eq!(
        chain(SEED_DRAW, &[&ACT, &TARGET, &TOPIC]),
        (vec![3, 1, 1], 2336)
    );
    let halves: &[u32] = &[ONE / 2, ONE / 2];
    assert_eq!(chain((1 << 63) - 1, &[halves]), (vec![0], ONE / 2));
    assert_eq!(chain(1 << 63, &[halves]), (vec![1], ONE / 2));
    assert_eq!(chain(0, &[&[0, ONE]]), (vec![1], ONE));
    assert_eq!(chain(u64::MAX, &[]), (vec![], ONE));
    assert_eq!(chain(u64::MAX, &[&[ONE]]), (vec![0], ONE));
    let rare: &[u32] = &[ONE - 1, 1];
    assert_eq!(chain(u64::MAX, &[rare, rare]), (vec![1, 1], 1));
}

#[test]
fn a_choice_step_needs_whole_weights_and_there_are_three() {
    for refused in [&[][..], &[ONE - 1][..], &[ONE, 1][..]] {
        assert_eq!(
            ChoiceChainV1::new(0).step(refused),
            Err(AgentDecisionError::InvalidChoiceStep),
            "{refused:?}"
        );
    }
    let mut chain = ChoiceChainV1::new(0);
    for _ in 0..3 {
        assert_eq!(chain.step(&[ONE]), Ok(0));
    }
    assert_eq!(
        chain.step(&[ONE]),
        Err(AgentDecisionError::InvalidChoiceStep)
    );
}

#[test]
fn sampling_digests_match_their_golden_vectors() {
    assert_eq!(sampled(0, 5).mode(), 0);
    assert_eq!(sampled(1, 5).mode(), 1);
    assert_golden("decoding_digest", &sampled(1000, 0).digest(None));
    assert_golden("capped_decoding_digest", &sampled(0, 5).digest(Some(280)));
    assert_golden("table_digest", &exponential_table_digest());
    assert_golden(
        "weight_vector_digest",
        &weight_vector_digest(&ACT, Some(&TARGET), Some(&TOPIC), None),
    );
    assert_golden(
        "keyed_weight_vector_digest",
        &weight_vector_digest(&[ONE - 1, 1], None, None, Some(&[0x0F; 32])),
    );
}

fn slot() -> ReplaySlotV1 {
    ReplaySlotV1 {
        subject: resident(),
        tick: 7,
        kind: RequestKindV1::Decision,
        ordinal: 0,
    }
}

const fn answer(
    subject: EntityId,
    grant_seq: u64,
    modality: ConsentModalityV1,
    admitted: bool,
) -> ConsentAnswerV1 {
    ConsentAnswerV1 {
        subject,
        grant_seq,
        modality,
        admitted,
    }
}

/// Two answers, out of order.
fn consent_answers() -> Vec<ConsentAnswerV1> {
    vec![
        answer(friend(), 1, ConsentModalityV1::Remember, true),
        answer(resident(), 3, ConsentModalityV1::ExternalProcessing, false),
    ]
}

#[test]
fn consent_answers_match_their_golden_vectors() {
    let none = ConsentAnswersV1::default();
    let some = ConsentAnswersV1::try_new(consent_answers()).test_ok();
    assert_golden("answers_empty", &none.encode());
    assert_golden("answers_empty_digest", &none.digest(&PROVENANCE_KEY));
    assert_golden("answers", &some.encode());
    assert_golden("answers_digest", &some.digest(&PROVENANCE_KEY));
    let mut ordered = consent_answers();
    ordered.reverse();
    assert_eq!(some.answers(), ordered);
    assert_eq!(ConsentAnswersV1::decode(&some.encode()), Ok(some));
    assert_eq!(ConsentAnswersV1::decode(&none.encode()), Ok(none));
    let timeline = TimelineId::from_ulid(Ulid::from(span(0x00)));
    assert_golden(
        "answers_record_id",
        &consent_answers_record_id(timeline, slot()),
    );
    assert_eq!(CONSENT_ANSWERS_RECORD_TYPE, 1);
}

#[test]
fn consent_answers_are_put_in_order_and_are_unique_and_bounded() {
    let mut twice = consent_answers();
    twice.push(answer(friend(), 1, ConsentModalityV1::Remember, false));
    let mut by_modality = vec![
        answer(resident(), 3, ConsentModalityV1::ExternalProcessing, true),
        answer(resident(), 3, ConsentModalityV1::Remember, true),
        answer(resident(), 2, ConsentModalityV1::ExternalProcessing, true),
    ];
    let sorted = ConsentAnswersV1::try_new(by_modality.clone()).test_ok();
    by_modality.reverse();
    assert_eq!(sorted.answers(), by_modality);
    let numbered = |count: u64| {
        (0..count)
            .map(|index| {
                answer(
                    friend(),
                    u64::MAX - count + index,
                    ConsentModalityV1::ExternalProcessing,
                    true,
                )
            })
            .collect::<Vec<_>>()
    };
    for refused in [twice, numbered(1025)] {
        assert_eq!(ConsentAnswersV1::try_new(refused), Err(REFUSED));
    }
    let largest = ConsentAnswersV1::try_new(numbered(1024)).test_ok();
    assert_eq!(largest.encode().len(), 30_723);
    assert_eq!(ConsentAnswersV1::decode(&largest.encode()), Ok(largest));
    let bytes = golden_bytes("answers");
    for (path, value) in [(&[0, 2][..], Value::from(8)), (&[0, 3][..], Value::from(1))] {
        let changed = patched(&bytes, path, value);
        assert_eq!(
            ConsentAnswersV1::decode(&changed),
            Err(AgentDecisionError::MalformedWire)
        );
    }
    let mut items = from_cbor(&bytes);
    if let Value::Array(answers) = &mut items {
        answers.reverse();
    }
    assert_eq!(
        ConsentAnswersV1::decode(&to_cbor(&items)),
        Err(AgentDecisionError::MalformedWire)
    );
}

fn binding() -> CatalogueBindingV1 {
    CatalogueBindingV1 {
        correlation_id: span(0x80),
        act_table_version: 1,
        act_kinds: BTreeSet::from([2, 0, 1]),
        speech_topics: Some([0x72; 32]),
        resident_goals: None,
        resident_memory_codes: Some([0x73; 32]),
    }
}

/// The `OBS1` of one present record of the resident.
fn observation_of_one_record() -> CanonicalBytes {
    let hash = |byte| Hash::from_bytes([byte; 32]);
    let timeline = TimelineId::from_ulid(Ulid::from(span(0)));
    let value = CanonicalBytes::from_vec(b"one observed value".to_vec());
    let artifact = ObservationArtifactV1::try_new(value).test_ok();
    let record = ObservationRecordV1::try_from_draft(ObservationRecordDraftV1 {
        participant_id: resident(),
        resource: "projection.profile".to_owned(),
        data_category: "profile.preferences".to_owned(),
        status: ObservationStatusV1::Present,
        artifact_digest: Some(artifact.digest()),
        source_timeline: timeline,
        source_position: Seq::from_u64(7),
        schema: "profile.v1".to_owned(),
        source_digest: hash(3),
        projection_digest: Some(hash(4)),
        provenance_digest: hash(5),
        minimization_revision: hash(6),
    })
    .test_ok();
    ObservationSnapshotV1::try_from_draft(ObservationSnapshotDraftV1 {
        principal: PrincipalRefV1::try_new([7; 16], "host.test").test_ok(),
        participant_id: resident(),
        plugin_id: PluginId::from_ulid(Ulid::from(span(0x20))),
        installation_id: [0x22; 16],
        timeline_id: timeline,
        observed_through: Seq::from_u64(7),
        authority_timeline: timeline,
        authority_position: Seq::from_u64(9),
        authorization_request_digest: hash(0x23),
        authorization_decision_digest: hash(0x24),
        grant_chain_bindings: vec![hash(0x25)],
        consent_policy_revision: hash(0x26),
        capability_policy_revision: hash(0x27),
        revocation_epoch: 0,
        visibility_policy_revision: hash(0x28),
        schema_revision: hash(0x29),
        minimization_revision: hash(6),
        records: vec![record],
        artifacts: vec![artifact],
        prior_snapshot_digest: None,
        provenance_digest: hash(0x2A),
    })
    .test_ok()
    .encode()
    .test_ok()
}

#[test]
fn a_bound_input_and_its_check_are_made_of_the_framed_digests() {
    let snapshot = observation_of_one_record();
    assert_golden("observation", snapshot.as_slice());
    let observation = blake3::hash(snapshot.as_slice());
    let state = blake3::hash(&golden_bytes("state"));
    let observed = observation_digest(&PROVENANCE_KEY, observation.as_bytes());
    let remembered = state_digest(&PROVENANCE_KEY, state.as_bytes());
    let prompt = prompt_digest(&PROVENANCE_KEY, "You are Ada.");
    let render = prompt_render_digest("decision", 1, &[0x71; 32]);
    let mut reversed = closure_fields().weights;
    reversed.reverse();

    assert_golden("observation_digest", &observed);
    assert_golden("state_digest", &remembered);
    assert_golden("prompt_digest", &prompt);
    assert_golden("render_digest", &render);
    assert_golden("catalogue_hash", &binding().catalogue_hash());
    assert_golden("loaded_weights_digest", &loaded_weights_digest(&reversed));
    assert_golden("goal_rank", &resident_goal_rank(resident(), 2));

    let configuration = ModelConfigurationV1 {
        kind: ConfigurationKindV1::Local,
        digest: closure(closure_fields()).digest(),
    };
    let input = ProviderInputV1 {
        request_v1_digest: [0x74; 32],
        observation_digest: observed,
        state_digest: remembered,
        content_root_digest: golden_digest("prompt_root"),
        prompt_digest: prompt,
        configuration,
        tier: TierV1::Strict,
        run_id: [4; 16],
        phase: 0,
        seed_draw: SEED_DRAW,
        slot: slot(),
        consent_answer_digest: ConsentAnswersV1::default().digest(&PROVENANCE_KEY),
    };
    let sections: Vec<[u8; 32]> = golden_bytes("prompt_sections")
        .chunks(32)
        .map(|section| section.try_into().unwrap_or_default())
        .collect();
    let check = ReplayCheckV1 {
        slot: slot(),
        content: ContentDigestsV1 {
            root: golden_digest("prompt_root"),
            sections: sections.try_into().unwrap_or_default(),
        },
        render_digest: render,
        closure: configuration,
        catalogue_hash: binding().catalogue_hash(),
        decoding_digest: sampled(1000, 0).digest(None),
        seed_draw: SEED_DRAW,
    };
    assert_golden("bound_input", &input.encode());
    assert_golden("bound_check", &check.encode());
}

const fn memory_key(values: Vec<ContentValueV1>) -> MemoryKeyV1 {
    MemoryKeyV1 { kind: 1, values }
}

fn asked_key() -> MemoryKeyV1 {
    memory_key(vec![
        ContentValueV1::Entity(friend()),
        ContentValueV1::Entity(resident()),
        ContentValueV1::Code(8),
    ])
}

fn asked() -> StateMemoryV1 {
    StateMemoryV1 {
        key: asked_key(),
        salience: 100,
        tick: 4,
    }
}

const fn goal(code: u16, progress: i64) -> GoalV1 {
    GoalV1 {
        goal: code,
        progress,
    }
}

const fn known(entity: EntityId) -> StateRelationshipV1 {
    StateRelationshipV1 {
        entity,
        familiarity: 10,
        trust: 0,
        affinity: 0,
        heard: 4,
        exchanged: None,
    }
}

fn answered_by_place() -> StateRelationshipV1 {
    StateRelationshipV1 {
        entity: place(),
        familiarity: 20,
        trust: -7,
        affinity: 12,
        heard: 8,
        exchanged: Some(8),
    }
}

const fn nothing(tick: u64, resident: EntityId) -> ResidentStateEventFieldsV1 {
    ResidentStateEventFieldsV1 {
        resident,
        tick,
        removed_memory: vec![],
        set_memory: vec![],
        set_goals: vec![],
        removed_relationships: vec![],
        set_relationships: vec![],
    }
}

fn first_step() -> ResidentStateEventFieldsV1 {
    ResidentStateEventFieldsV1 {
        set_memory: vec![asked()],
        set_goals: vec![goal(2, 0)],
        set_relationships: vec![known(friend())],
        ..nothing(5, resident())
    }
}

fn later_step() -> ResidentStateEventFieldsV1 {
    ResidentStateEventFieldsV1 {
        removed_memory: vec![asked_key()],
        set_goals: vec![goal(2, 5)],
        removed_relationships: vec![friend()],
        set_relationships: vec![answered_by_place()],
        ..nothing(9, resident())
    }
}

fn event(fields: ResidentStateEventFieldsV1) -> ResidentStateEventV1 {
    ResidentStateEventV1::try_new(fields).test_ok()
}

#[test]
fn resident_state_and_its_events_match_their_golden_vectors() {
    let empty = StateRecordV1::empty(resident());
    let first = event(first_step());
    let later = event(later_step());
    let state = first.apply(&empty).test_ok();
    let after = later.apply(&state).test_ok();

    assert_golden("state_empty", &empty.encode());
    assert_golden("state", &state.encode());
    assert_golden("state_later", &after.encode());
    assert_golden("state_event", &first.encode());
    assert_golden("state_event_removals", &later.encode());
    assert_eq!(first.fields(), &first_step());
    assert_eq!(state.fields().horizon, Some(4));
    assert_eq!(ResidentStateEventV1::decode(&first.encode()), Ok(first));
    assert_eq!(ResidentStateEventV1::decode(&later.encode()), Ok(later));
    for record in [empty, state, after] {
        assert_eq!(StateRecordV1::decode(&record.encode()), Ok(record));
    }
}

#[test]
fn a_state_event_replaces_what_it_sets_and_keeps_the_rest() {
    let state = event(first_step())
        .apply(&StateRecordV1::empty(resident()))
        .test_ok();
    let again = StateMemoryV1 {
        salience: 110,
        tick: 6,
        ..asked()
    };
    let next = event(ResidentStateEventFieldsV1 {
        set_memory: vec![again.clone()],
        set_goals: vec![goal(3, -1)],
        set_relationships: vec![answered_by_place()],
        ..nothing(7, resident())
    })
    .apply(&state)
    .test_ok();
    assert_eq!(
        next.fields(),
        &StateRecordFieldsV1 {
            resident: resident(),
            horizon: Some(6),
            memory: vec![again],
            goals: vec![goal(2, 0), goal(3, -1)],
            relationships: vec![known(friend()), answered_by_place()],
        }
    );
    assert_eq!(event(nothing(7, friend())).apply(&state), Err(REFUSED));
}

type StateChange = fn(&mut StateRecordFieldsV1);

fn state_fields() -> StateRecordFieldsV1 {
    StateRecordFieldsV1 {
        resident: resident(),
        horizon: Some(4),
        memory: vec![asked()],
        goals: vec![goal(2, 0)],
        relationships: vec![known(friend())],
    }
}

fn many_memories(count: u64) -> Vec<StateMemoryV1> {
    (0..count)
        .map(|index| StateMemoryV1 {
            key: memory_key(vec![ContentValueV1::Integer(
                i64::MIN + i64::try_from(count - index).unwrap_or_default(),
            )]),
            salience: 1 << 30,
            tick: u64::MAX,
        })
        .collect()
}

#[test]
fn a_state_record_holds_every_scale_and_order() {
    let accepted: [StateChange; 4] = [
        |fields| fields.memory[0].salience = 1 << 30,
        |fields| fields.memory = many_memories(2000),
        |fields| fields.relationships[0].familiarity = 1000,
        |fields| {
            fields.relationships[0].trust = -1000;
            fields.relationships[0].affinity = 1000;
        },
    ];
    for change in accepted {
        let mut fields = state_fields();
        change(&mut fields);
        assert!(StateRecordV1::try_new(fields).is_ok());
    }
    let refused: [StateChange; 9] = [
        |fields| fields.memory[0].key.values = vec![ContentValueV1::Boolean(true)],
        |fields| fields.memory[0].salience = (1 << 30) + 1,
        |fields| fields.memory = vec![asked(), asked()],
        |fields| fields.goals = vec![goal(3, 0), goal(2, 0)],
        |fields| fields.relationships = vec![known(place()), known(friend())],
        |fields| fields.relationships[0].familiarity = 1001,
        |fields| fields.relationships[0].trust = -1001,
        |fields| fields.relationships[0].affinity = 1001,
        |fields| fields.memory = many_memories(2400),
    ];
    for (index, change) in refused.into_iter().enumerate() {
        let mut fields = state_fields();
        change(&mut fields);
        assert_eq!(StateRecordV1::try_new(fields), Err(REFUSED), "{index}");
    }
}

type EventChange = fn(&mut ResidentStateEventFieldsV1);

#[test]
fn a_state_event_holds_every_bound() {
    let refused: [EventChange; 8] = [
        |fields| fields.tick = 0,
        |fields| fields.removed_memory = vec![memory_key(vec![ContentValueV1::Boolean(false)])],
        |fields| fields.removed_memory = vec![asked_key(), asked_key()],
        |fields| fields.removed_relationships = vec![place(), friend()],
        |fields| fields.set_memory = vec![asked(), asked()],
        |fields| fields.set_goals = vec![goal(2, 0), goal(2, 1)],
        |fields| fields.set_relationships = vec![known(friend()), known(friend())],
        |fields| fields.removed_relationships = (0..500).map(numbered_entity).collect(),
    ];
    for (index, change) in refused.into_iter().enumerate() {
        let mut fields = first_step();
        change(&mut fields);
        assert_eq!(
            ResidentStateEventV1::try_new(fields),
            Err(REFUSED),
            "{index}"
        );
    }
    let mut removals = nothing(1, resident());
    removals.removed_relationships = vec![entity(0x30), entity(0x40)];
    let removals = event(removals);
    assert_eq!(
        ResidentStateEventV1::decode(&removals.encode()),
        Ok(removals)
    );
}

const fn numbered_entity(index: u128) -> EntityId {
    EntityId::from_ulid(Ulid(index))
}

#[test]
fn a_state_event_refuses_other_tags_horizons_and_orders() {
    let bytes = golden_bytes("state_event_removals");
    for (path, value) in [
        (&[4][..], Value::from(9)),
        (&[5, 0, 0][..], Value::from(2)),
        (&[7, 0][..], Value::Array(vec![Value::Bytes(vec![0; 15])])),
        (&[7, 1][..], Value::from(1)),
    ] {
        let changed = patched(&bytes, path, value);
        assert!(ResidentStateEventV1::decode(&changed).is_err(), "{path:?}");
    }
    let mut tree = from_cbor(&bytes);
    if let Value::Array(items) = &mut tree {
        if let Value::Array(operations) = &mut items[7] {
            operations.reverse();
        }
    }
    assert_eq!(
        ResidentStateEventV1::decode(&to_cbor(&tree)),
        Err(AgentDecisionError::MalformedWire)
    );
}

/// Decodes one record and encodes it again.
type Recode = fn(&[u8]) -> Result<Vec<u8>, AgentDecisionError>;

fn recode_closure(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    ModelArtifactClosureV1::decode(bytes).map(|value| value.encode())
}

fn recode_environment(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    ModelExecutionEnvironmentV1::decode(bytes).map(|value| value.encode())
}

fn recode_answers(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    ConsentAnswersV1::decode(bytes).map(|value| value.encode())
}

fn recode_state(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    StateRecordV1::decode(bytes).map(|value| value.encode())
}

fn recode_event(bytes: &[u8]) -> Result<Vec<u8>, AgentDecisionError> {
    ResidentStateEventV1::decode(bytes).map(|value| value.encode())
}

const RECORDS: [(&str, Recode); 8] = [
    ("closure", recode_closure),
    ("environment_cpu", recode_environment),
    ("environment_gpu", recode_environment),
    ("answers", recode_answers),
    ("state", recode_state),
    ("state_later", recode_state),
    ("state_event", recode_event),
    ("state_event_removals", recode_event),
];

#[test]
fn only_the_exact_bytes_of_a_record_are_read() {
    for (name, recode) in RECORDS {
        let bytes = golden_bytes(name);
        assert_eq!(recode(&bytes), Ok(bytes.clone()), "{name}");
        let tree = from_cbor(&bytes);
        for variant in with_a_float(&tree) {
            assert!(recode(&to_cbor(&variant)).is_err(), "{name}: {variant:?}");
        }
        for variant in cut_short(&tree) {
            let shortened = to_cbor(&variant);
            if let Ok(again) = recode(&shortened) {
                assert_eq!(again, shortened, "{name}");
            }
        }
        let mut longer = bytes;
        longer.push(0);
        assert!(recode(&longer).is_err(), "{name}");
    }
}
