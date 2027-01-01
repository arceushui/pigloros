//! The execution of the sub-cases (requirements sections 3 to 5).
//!
//! Each sub-case has one fresh in-process Gateway, its exchanges sent as raw HTTP requests
//! through the public `router` and `spectator_router` of that Gateway, with no socket.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderName, HeaderValue, Method, Request, Uri};
use axum::Router;
use piglor_gateway::local_erasure_composition::LocalErasureServeV1;
use piglor_gateway::local_principal::{
    local_gateway, provision_on_host, LocalConsentDraftV1, LocalConsentGrantDraftV1,
    LocalPrincipalProvisionV1,
};
use piglor_gateway::mode_profile::{
    bind_gateway_mode_v1, GatewayModeBindingV1, GatewayModeProfileIdV1, GatewayServeCompositionV1,
};
use piglor_gateway::startup::{open_recovered_erasure_host, GatewayHostStoreV1};
use piglor_gateway::{
    router, spectator_router, AppState, Gateway, GatewayOperationV1, LedgerWriteMode,
};
use piglor_ledger::LedgerView;
use pos_core::{EntityId, ErasureRecoveryLimitsV1, PrincipalRefV1};
use pos_reference::evaluator::ResourceUsage;
use pos_runtime::{ErasureCoordinatorCompositionV1, ErasureExecutionHostV1};
use pos_store::StoreConfig;
use serde_json::{json, Map, Value};
use tokio::runtime::Runtime;
use tokio::time::Instant;
use tower::ServiceExt;
use ulid::Ulid;

use super::erasure_fixture::{hold_subject, local_erasure};
use super::grant_fixture::record_consent_grants;
use super::keyed_fixture::{keyed_gateway, Workers};
use super::payload::{
    CaptureV2, CompositionV2, ExchangeV2, MethodV2, RouteV2, RouterV2, SubCaseV2,
    ADVERSARIAL_TIMELINE_SLOT, FACTUAL_SLOT, FORK_TIMELINE_SLOT, ORDINARY_TIMELINE_SLOT, SLOTS,
    TIMELINE_SLOT,
};
use super::{ACTOR_ENTITY_ID, GOVERNANCE_RECORD_ID};
use crate::{cache_control_v1, captured_shape_v1, observation_v1, substitute_captured_v1};

/// The header an exchange with `actor` sends.
const ACTOR_HEADER: &str = "x-piglor-actor-entity";

/// The largest response body read; a Gateway response is at most 1 MiB.
const RESPONSE_LIMIT: usize = 2_097_152;

/// How long a sub-case's waiting exchanges are sent again, together. It stays below the case's
/// watchdog, so a resource that never completes is a mismatch, not a watchdog outcome.
const WAIT_LIMIT: Duration = Duration::from_secs(80);
/// The pause between two sends of a waiting exchange.
const WAIT_PAUSE: Duration = Duration::from_millis(50);

/// The executed sub-cases of one attempt.
pub(super) struct CaseRunV2 {
    records: Vec<Value>,
    matched: bool,
    usage: ResourceUsage,
}

impl CaseRunV2 {
    /// Whether every exchange of every sub-case matched and no canary was present.
    pub(super) const fn matched(&self) -> bool {
        self.matched
    }

    /// The measured usage of the attempt.
    pub(super) const fn usage(&self) -> ResourceUsage {
        self.usage
    }

    /// The `canonical-output` record of the attempt: RFC 8785 JSON and one LF.
    pub(super) fn output_record(&self, case_id: &str, family: &str) -> Vec<u8> {
        let record = json!({
            "case_id": case_id,
            "claim_layer": "gateway-client-conformance",
            "family": family,
            "oracle": {"kind": "canonical-output"},
            "output": {"subcases": self.records},
        });
        let mut bytes = record.to_string().into_bytes();
        bytes.push(b'\n');
        bytes
    }
}

/// One executed sub-case.
struct SubCaseRunV2 {
    record: Value,
    matched: bool,
    steps: u64,
    output_bytes: u64,
    events: u64,
}

/// Run every sub-case on its own Gateway. Without an async runtime nothing runs, and the
/// empty record set matches no oracle.
pub(super) fn run_case(
    subcases: &[SubCaseV2],
    capabilities: &[String],
    independent: bool,
) -> CaseRunV2 {
    let unavailable = CaseRunV2 {
        records: Vec::new(),
        matched: false,
        usage: ResourceUsage::default(),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_or(unavailable, |runtime| {
            let runs: Vec<SubCaseRunV2> = subcases
                .iter()
                .map(|subcase| run_subcase(&runtime, subcase, capabilities, independent))
                .collect();
            CaseRunV2 {
                matched: runs.iter().all(|run| run.matched),
                usage: ResourceUsage {
                    execution_steps: runs.iter().map(|run| run.steps).sum(),
                    output_bytes: runs.iter().map(|run| run.output_bytes).sum(),
                    event_count: runs.iter().map(|run| run.events).sum(),
                    ..ResourceUsage::default()
                },
                records: runs.into_iter().map(|run| run.record).collect(),
            }
        })
}

fn run_subcase(
    runtime: &Runtime,
    subcase: &SubCaseV2,
    capabilities: &[String],
    independent: bool,
) -> SubCaseRunV2 {
    let unavailable = SubCaseRunV2 {
        record: json!({"id": subcase.id, "exchanges": []}),
        matched: false,
        steps: 0,
        output_bytes: 0,
        events: 0,
    };
    composed(runtime, subcase.composition).map_or(unavailable, |composed| {
        let ComposedV2 {
            gateway,
            store: _store,
            workers,
            own,
        } = composed;
        own.as_ref().unwrap_or(runtime).block_on(exchange_all(
            (gateway, workers),
            subcase,
            capabilities,
            independent,
        ))
    })
}

/// The Gateway of one sub-case with what it needs while it serves.
struct ComposedV2 {
    gateway: Gateway,
    store: Option<ScratchStore>,
    workers: Option<Workers>,
    /// The runtime of a Gateway whose workers need their own.
    own: Option<Runtime>,
}

/// The Gateway of `composition`. The Gateway schedules its maintenance on the runtime it is
/// built in.
fn composed(runtime: &Runtime, composition: CompositionV2) -> Option<ComposedV2> {
    if composition == CompositionV2::AuthorizedKeyed {
        return keyed_gateway().map(|keyed| ComposedV2 {
            gateway: keyed.gateway,
            store: Some(keyed.store),
            workers: Some(keyed.workers),
            own: Some(keyed.runtime),
        });
    }
    let _context = runtime.enter();
    compose(composition).map(|(gateway, store)| ComposedV2 {
        gateway,
        store,
        workers: None,
        own: None,
    })
}

pub(super) fn entity(text: &str) -> Option<EntityId> {
    Ulid::from_string(text).ok().map(EntityId::from_ulid)
}

fn host() -> Option<ErasureExecutionHostV1> {
    ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    )
    .ok()
}

/// The Gateway of a composition (requirements section 3), with the store file it serves when
/// it has one. The `authorized-erasure` compositions also compose the Local erasure authority
/// over that store (#1449), and `authorized-erasure-closed` the closed one.
///
/// `open` is the unprotected in-process harness Gateway. `authorized`,
/// `authorized-air-gapped`, `authorized-consented` and `authorized-rooms` are the production
/// serve composition (#1361, #1360, #309, #303): the first `serve` binds a fresh `SQLite` store
/// to the Local or the Air-Gapped execution mode, a fixture Local Principal document is
/// provisioned into it with the production `provision_on_host`, and the Gateway is composed
/// over that store by `local_gateway` under that binding, which requires the recorded
/// Principal for every protected operation.
fn compose(composition: CompositionV2) -> Option<(Gateway, Option<ScratchStore>)> {
    composition
        .mode()
        .map_or_else(open_gateway, |id| authorized_gateway(id, composition))
}

/// The unprotected in-process harness Gateway of the `open` composition.
fn open_gateway() -> Option<(Gateway, Option<ScratchStore>)> {
    host()
        .and_then(|host| Gateway::unprotected_for_harness(host).ok())
        .map(|gateway| (gateway, None))
}

/// The production serve composition over a fresh store bound to the execution mode `id`,
/// whose fixture Principal is the document of `composition`.
fn authorized_gateway(
    id: GatewayModeProfileIdV1,
    composition: CompositionV2,
) -> Option<(Gateway, Option<ScratchStore>)> {
    let store = ScratchStore::new();
    let closed = ErasureCoordinatorCompositionV1::closed();
    let bundle = store.write_closure(id);
    store_host(&store, &closed)
        .and_then(|mut host| bind_mode(&mut host, id, bundle.clone()))
        .and_then(|_| provision_store(&store, composition))
        .and_then(|()| erasure_authority(&store, composition))
        .and_then(|erasure| store_host(&store, erasure.composition()))
        .and_then(|mut host| {
            bind_mode(&mut host, id, bundle)
                .filter(|_| !composition.holds_erasure() || hold_fixture_subject(&mut host))
                .and_then(|mode| {
                    local_gateway(
                        host,
                        None,
                        &mode,
                        piglor_gateway::PositiveRegistrationV1::Refused,
                    )
                    .ok()
                })
        })
        .map(|gateway| (gateway, Some(store)))
}

/// The erasure authority of `composition` over `store`: the Local erasure authority under
/// the fixture bundle of an `authorized-erasure` composition (#1449), else the closed one.
fn erasure_authority(
    store: &ScratchStore,
    composition: CompositionV2,
) -> Option<LocalErasureServeV1> {
    composition.erasure_bundle_expiry().map_or_else(
        || Some(LocalErasureServeV1::closed()),
        |expiry| {
            std::fs::create_dir(store.directory())
                .ok()
                .and_then(|()| local_erasure(&store.path_text(), &store.directory(), expiry))
        },
    )
}

/// Admit one erasure of the fixture actor's subject on `host` before it serves.
fn hold_fixture_subject(host: &mut ErasureExecutionHostV1) -> bool {
    fixture_principal()
        .zip(entity(ACTOR_ENTITY_ID))
        .and_then(|(principal, actor)| hold_subject(host, &principal, actor))
        .is_some()
}

/// The fixture Local Principal.
pub(super) fn fixture_principal() -> Option<PrincipalRefV1> {
    PrincipalRefV1::try_new([1; 16], "gateway.fixture").ok()
}

/// The recovered production host of `store` with the erasure authority `composition`.
pub(super) fn store_host(
    store: &ScratchStore,
    composition: &ErasureCoordinatorCompositionV1,
) -> Option<ErasureExecutionHostV1> {
    open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: store.path_text(),
        },
        GatewayHostStoreV1::Standard,
        composition,
    )
    .ok()
}

/// Bind the store of `host` to the execution mode `id` over a loopback composition, as every
/// `serve` does: the first binds the empty store, a later one attaches to that binding.
pub(super) fn bind_mode(
    host: &mut ErasureExecutionHostV1,
    id: GatewayModeProfileIdV1,
    bundle: Option<PathBuf>,
) -> Option<GatewayModeBindingV1> {
    bind_gateway_mode_v1(
        id,
        GatewayServeCompositionV1 {
            tcp_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            owntracks_owner_key: None,
            fork_admission_socket: None,
            ledger_source: None,
            network_grants: BTreeSet::new(),
            listed_hosts: BTreeSet::new(),
            bundle,
        },
        host,
    )
    .ok()
}

/// The fixture Local Principal document of an authorized composition, as the fixture actor:
/// its operations, its one consent and its governance record.
///
/// `authorized` and `authorized-air-gapped` may create Timelines, read their Events and read
/// their own Session, and hold no action, signal or network grant. `authorized-consented` may
/// also revoke a consent and request an export, and its one consent, by the fixture actor to
/// itself, governs Timeline and export creation and permits no export. `authorized-rooms` may
/// create Timelines, read its Session, revoke a consent, create, derive and read Scenario Rooms,
/// create and read Decision Previews and their evidence, create and read Preferences and
/// `OptionSpec`s, read Projections, submit simulated actions, request and read exports and create
/// and read Replays; it records the fixture governance record, and its one consent governs Timeline
/// and export creation and permits export, so a room may name it as its `privacy_export_ref`. The `authorized-erasure`
/// compositions (#1449) may request and read their own erasures and nothing else.
fn document(composition: CompositionV2, actor: EntityId) -> FixtureDocument {
    let consent = |export_permitted| LocalConsentDraftV1 {
        subject: actor,
        grantee: actor,
        grants: vec![LocalConsentGrantDraftV1 {
            purpose: "operation".to_owned(),
            data_categories: vec!["export".to_owned(), "timeline".to_owned()],
            export_permitted,
            fork_permitted: false,
        }],
    };
    match composition {
        CompositionV2::AuthorizedConsented | CompositionV2::AuthorizedRooms => {
            consented_document(composition == CompositionV2::AuthorizedRooms, &consent)
        }
        CompositionV2::AuthorizedErasure
        | CompositionV2::AuthorizedErasureHeld
        | CompositionV2::AuthorizedErasureExpired
        | CompositionV2::AuthorizedErasureClosed => (
            vec![
                GatewayOperationV1::REQUEST_ERASURE,
                GatewayOperationV1::READ_ERASURE,
            ],
            None,
            None,
        ),
        CompositionV2::Open
        | CompositionV2::Authorized
        | CompositionV2::AuthorizedAirGapped
        | CompositionV2::AuthorizedKeyed => (
            vec![
                GatewayOperationV1::CREATE_TIMELINE,
                GatewayOperationV1::READ_EVENTS,
                GatewayOperationV1::READ_SESSION,
            ],
            None,
            None,
        ),
    }
}

/// The document of `authorized-rooms` if `rooms`, else of `authorized-consented`, with its
/// one consent from `consent` given whether it permits export.
fn consented_document(
    rooms: bool,
    consent: &dyn Fn(bool) -> LocalConsentDraftV1,
) -> FixtureDocument {
    if rooms {
        (
            vec![
                GatewayOperationV1::CREATE_TIMELINE,
                GatewayOperationV1::READ_SESSION,
                GatewayOperationV1::READ_PROJECTION,
                GatewayOperationV1::REVOKE_CONSENT,
                GatewayOperationV1::CREATE_SCENARIO_ROOM,
                GatewayOperationV1::DERIVE_SCENARIO_ROOM,
                GatewayOperationV1::READ_SCENARIO_ROOM,
                GatewayOperationV1::CREATE_DECISION_PREVIEW,
                GatewayOperationV1::READ_DECISION_PREVIEW,
                GatewayOperationV1::SUBMIT_WORLD_ACTION,
                GatewayOperationV1::CREATE_EXPORT,
                GatewayOperationV1::READ_EXPORT,
                GatewayOperationV1::READ_EXPORT_MEMBER,
                GatewayOperationV1::CREATE_FORK,
                GatewayOperationV1::READ_FORK,
                GatewayOperationV1::CREATE_ENSEMBLE,
                GatewayOperationV1::READ_ENSEMBLE,
                GatewayOperationV1::READ_ENSEMBLE_RESULT,
                GatewayOperationV1::CREATE_PREFERENCE,
                GatewayOperationV1::READ_PREFERENCE,
                GatewayOperationV1::CREATE_OPTION_SPEC,
                GatewayOperationV1::READ_OPTION_SPEC,
                GatewayOperationV1::READ_PREVIEW_EVIDENCE,
                GatewayOperationV1::CREATE_REPLAY,
                GatewayOperationV1::READ_REPLAY,
            ],
            Some(consent(true)),
            entity(GOVERNANCE_RECORD_ID),
        )
    } else {
        (
            vec![
                GatewayOperationV1::CREATE_TIMELINE,
                GatewayOperationV1::READ_EVENTS,
                GatewayOperationV1::READ_SESSION,
                GatewayOperationV1::REVOKE_CONSENT,
                GatewayOperationV1::CREATE_EXPORT,
            ],
            Some(consent(false)),
            None,
        )
    }
}

/// The operations, consent and governance record of a fixture Local Principal document.
type FixtureDocument = (
    Vec<GatewayOperationV1>,
    Option<LocalConsentDraftV1>,
    Option<EntityId>,
);

/// Provision the fixture Local Principal of `composition` into `store`. Only its document is
/// fixture data. A document with consents provisions in two phases, its consent grants recorded
/// between them.
fn provision_store(store: &ScratchStore, composition: CompositionV2) -> Option<()> {
    fixture_principal()
        .zip(entity(ACTOR_ENTITY_ID))
        .and_then(|(principal, actor)| {
            let (operations, consent, governance) = document(composition, actor);
            LocalPrincipalProvisionV1::try_new_provisioned(
                &principal,
                [actor],
                operations,
                consent.as_ref(),
                governance,
            )
            .ok()
            .map(|provision| (provision, consent))
        })
        .and_then(|(provision, consent)| {
            provision_phase(store, &provision).and_then(|()| {
                consent.map_or(Some(()), |consent| {
                    record_consent_grants(&store.path_text(), &consent)
                        .and_then(|()| provision_phase(store, &provision))
                })
            })
        })
}

/// Run the next provisioning phase of `provision` in `store`.
fn provision_phase(store: &ScratchStore, provision: &LocalPrincipalProvisionV1) -> Option<()> {
    store_host(store, &ErasureCoordinatorCompositionV1::closed())
        .and_then(|mut host| provision_on_host(&mut host, provision).ok())
}

/// The files of the committed one-file bundle closure of the Gateway's tests.
const CLOSURE_FILES: [(&str, &[u8]); 2] = [
    (
        "manifest.json",
        include_bytes!("../../../piglor-gateway/tests/data/air_gapped_closure/manifest.json"),
    ),
    (
        "notice.txt",
        include_bytes!("../../../piglor-gateway/tests/data/air_gapped_closure/notice.txt"),
    ),
];

/// One sub-case's `SQLite` file in the temporary directory, removed with its journal files when
/// the sub-case ends.
pub(super) struct ScratchStore {
    path: PathBuf,
}

impl ScratchStore {
    pub(super) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        Self {
            path: std::env::temp_dir().join(format!(
                "pos-gateway-conformance-{}-{unique}-{}.sqlite",
                std::process::id(),
                Ulid::generate()
            )),
        }
    }

    pub(super) fn path_text(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }

    /// The folder beside the store that holds its Air-Gapped bundle closure.
    fn closure_folder(&self) -> PathBuf {
        let mut folder = self.path.clone().into_os_string();
        folder.push("-closure");
        PathBuf::from(folder)
    }

    /// Write the committed closure for the mode `id` that serves under one. A
    /// closure that could not be written is refused when the store is bound.
    fn write_closure(&self, id: GatewayModeProfileIdV1) -> Option<PathBuf> {
        (id == GatewayModeProfileIdV1::AirGapped).then(|| {
            let folder = self.closure_folder();
            std::fs::create_dir_all(&folder)
                .and_then(|()| {
                    CLOSURE_FILES
                        .iter()
                        .try_for_each(|(name, bytes)| std::fs::write(folder.join(name), bytes))
                })
                .ok();
            folder
        })
    }

    /// The directory beside the store an `authorized-erasure` composition keeps its fixture
    /// trust state, bundle and credentials in.
    pub(super) fn directory(&self) -> PathBuf {
        let mut directory = self.path.clone().into_os_string();
        directory.push("-erasure");
        PathBuf::from(directory)
    }
}

impl Drop for ScratchStore {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm", ".gateway-mode.lock"] {
            let mut path = self.path.clone().into_os_string();
            path.push(suffix);
            drop(std::fs::remove_file(path));
        }
        drop(std::fs::remove_dir_all(self.directory()));
        drop(std::fs::remove_dir_all(self.closure_folder()));
    }
}

/// The header that carries the idempotency key of every request.
const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// `text` with each slot literal replaced by its captured value.
fn filled(text: &str, slots: &Slots) -> String {
    SLOTS.into_iter().fold(text.to_owned(), |text, slot| {
        text.replace(slot, slots.value(slot))
    })
}

/// The raw HTTP request of an exchange, with each slot of its path and body replaced by the
/// captured value. It carries the exchange's idempotency key, else the sub-case ID; routes
/// without one ignore it.
fn request(exchange: &ExchangeV2, slots: &Slots, subcase: &str) -> Request<Body> {
    let body = exchange.body.as_ref().map_or_else(Body::empty, |value| {
        Body::from(filled(&value.to_string(), slots))
    });
    let mut request = Request::new(body);
    *request.method_mut() = match exchange.method {
        MethodV2::Get => Method::GET,
        MethodV2::Post => Method::POST,
    };
    *request.uri_mut() = Uri::try_from(filled(&exchange.path, slots)).unwrap_or_default();
    request
        .headers_mut()
        .insert(header::HOST, HeaderValue::from_static("localhost"));
    if exchange.body.is_some() {
        request.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
    }
    if exchange.actor() {
        request
            .headers_mut()
            .insert(ACTOR_HEADER, HeaderValue::from_static(ACTOR_ENTITY_ID));
    }
    let key = exchange.key.as_deref().unwrap_or(subcase);
    request.headers_mut().extend(
        HeaderValue::from_str(key)
            .ok()
            .map(|value| (HeaderName::from_static(IDEMPOTENCY_KEY_HEADER), value)),
    );
    request
}

/// The slots that hold Timeline IDs.
const TIMELINE_SLOTS: [&str; 5] = [
    TIMELINE_SLOT,
    FACTUAL_SLOT,
    FORK_TIMELINE_SLOT,
    ORDINARY_TIMELINE_SLOT,
    ADVERSARIAL_TIMELINE_SLOT,
];

/// The captured values a sub-case's later exchanges name, by slot literal.
#[derive(Default)]
struct Slots(BTreeMap<&'static str, String>);

impl Slots {
    /// The captured value of `slot`, or the empty text before it.
    fn value(&self, slot: &str) -> &str {
        self.0.get(slot).map_or("", String::as_str)
    }

    /// The `(slot, value)` pairs that later responses echo: every captured value but the
    /// Timeline IDs, which normalization replaces.
    fn captured(&self) -> Vec<(&'static str, &str)> {
        self.0
            .iter()
            .filter(|(slot, _)| !TIMELINE_SLOTS.contains(slot))
            .map(|(slot, value)| (*slot, value.as_str()))
            .collect()
    }

    /// Fill the slots `capture` names from the response `parsed`. A value without its slot's
    /// shape is not captured, so it is observed as it was answered.
    fn capture(&mut self, capture: Option<CaptureV2>, parsed: Option<&Value>) {
        for &(slot, pointer) in capture.map(CaptureV2::fills).into_iter().flatten() {
            let value = parsed
                .and_then(|value| value.pointer(pointer))
                .and_then(Value::as_str)
                .filter(|value| captured_shape_v1(value, slot.ends_with("digest}")));
            self.0.remove(slot);
            self.0.extend(value.map(|value| (slot, value.to_owned())));
        }
    }
}

/// One answer of the Gateway.
struct AnswerV2 {
    status: u16,
    cache_control: Option<String>,
    bytes: Vec<u8>,
}

/// Send `exchange` once.
async fn send(service: Router, exchange: &ExchangeV2, slots: &Slots, subcase: &str) -> AnswerV2 {
    let Ok(response) = service.oneshot(request(exchange, slots, subcase)).await;
    let status = response.status().as_u16();
    let cache_control = cache_control_v1(
        response
            .headers()
            .get_all(header::CACHE_CONTROL)
            .iter()
            .map(HeaderValue::as_bytes),
    );
    let bytes = axum::body::to_bytes(response.into_body(), RESPONSE_LIMIT)
        .await
        .unwrap_or_default()
        .to_vec();
    AnswerV2 {
        status,
        cache_control,
        bytes,
    }
}

/// Whether `answer` is what `exchange` waits for, or it waits for nothing. An answer other
/// than `200` is final.
fn settled(exchange: &ExchangeV2, answer: &AnswerV2) -> bool {
    exchange.until.as_ref().is_none_or(|until| {
        answer.status != 200
            || serde_json::from_slice::<Value>(&answer.bytes)
                .ok()
                .is_some_and(|body| {
                    body.pointer(&until.pointer).and_then(Value::as_str) == Some(&until.value)
                })
    })
}

/// Send `exchange`, again while it waits and `deadline` is ahead.
async fn answer(
    service: Router,
    exchange: &ExchangeV2,
    (slots, subcase): (&Slots, &str),
    deadline: Instant,
) -> AnswerV2 {
    let mut answer = send(service.clone(), exchange, slots, subcase).await;
    while !settled(exchange, &answer) && Instant::now().checked_duration_since(deadline).is_none() {
        tokio::time::sleep(WAIT_PAUSE).await;
        answer = send(service.clone(), exchange, slots, subcase).await;
    }
    answer
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The loopback and public-listener routers of one Gateway.
fn routers(gateway: &Gateway) -> (Router, Router) {
    let state = AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    };
    (router(state.clone()), spectator_router(state))
}

/// Stop the workers of a Gateway that has any.
async fn stop_workers(workers: Option<Workers>) {
    if let Some(workers) = workers {
        workers.stop().await;
    }
}

/// `observation` with, when the expected body names the members it compares under
/// `selected`, only those members of its JSON body, each under its JSON pointer. An expected
/// body that names no member keeps the whole body, which therefore never equals it.
fn compared(mut observation: Value, expect: &Value) -> Value {
    let selected = expect
        .pointer("/body/selected")
        .and_then(Value::as_object)
        .filter(|selected| !selected.is_empty());
    if let (Some(selected), Some(body)) = (selected, observation.pointer("/body/json")) {
        let members: Map<String, Value> = selected
            .keys()
            .filter_map(|member| {
                body.pointer(member)
                    .map(|value| (member.clone(), value.clone()))
            })
            .collect();
        observation["body"] = json!({ "selected": members });
    }
    observation
}

/// Send every exchange of a sub-case in order and record its observations.
async fn exchange_all(
    (gateway, workers): (Gateway, Option<Workers>),
    subcase: &SubCaseV2,
    capabilities: &[String],
    independent: bool,
) -> SubCaseRunV2 {
    let (loopback, spectator) = routers(&gateway);
    let mut slots = Slots::default();
    let mut observations = Vec::with_capacity(subcase.exchanges.len());
    let mut run = SubCaseRunV2 {
        record: Value::Null,
        matched: true,
        steps: 0,
        output_bytes: 0,
        events: 0,
    };
    let mut present = false;
    let deadline = Instant::now() + WAIT_LIMIT;
    for exchange in &subcase.exchanges {
        let route = exchange.route();
        let held =
            route.is_some_and(|route| capabilities.iter().any(|held| held == route.capability()));
        let observation = if held {
            let service = match exchange.router {
                RouterV2::Loopback => loopback.clone(),
                RouterV2::Spectator => spectator.clone(),
            };
            let AnswerV2 {
                status,
                cache_control,
                bytes,
            } = answer(service, exchange, (&slots, &subcase.id), deadline).await;
            run.steps += 1;
            run.output_bytes += u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            run.events += route.filter(|_| status == 201).map_or(0, RouteV2::events);
            if exchange.router == RouterV2::Spectator {
                present |= subcase
                    .canary
                    .as_deref()
                    .is_some_and(|canary| contains(&bytes, canary.as_bytes()));
            }
            let parsed = serde_json::from_slice::<Value>(&bytes).ok();
            slots.capture(exchange.capture(), parsed.as_ref());
            let observed = observation_v1(
                status,
                cache_control.as_deref(),
                parsed.map(|value| substitute_captured_v1(value, &slots.captured())),
            );
            compared(observed, &exchange.expect)
        } else {
            json!({"refused": "capability-denied"})
        };
        run.matched &= observation == exchange.expect;
        observations.push(observation);
    }
    stop_workers(workers).await;
    drop(gateway.shutdown().await);
    let mut record = Map::new();
    record.insert("id".to_owned(), Value::from(subcase.id.as_str()));
    if subcase.canary.is_some() {
        record.insert("prohibited_data_present".to_owned(), Value::from(present));
    }
    if independent {
        let digest = blake3::hash(&serde_json::to_vec(&observations).unwrap_or_default());
        record.insert("digest".to_owned(), Value::from(digest.to_hex().as_str()));
    }
    record.insert("exchanges".to_owned(), Value::Array(observations));
    run.matched &= !present;
    run.record = Value::Object(record);
    run
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::{
        answer, bind_mode, compared, compose, entity, fixture_principal, keyed_gateway,
        provision_phase, settled, stop_workers, store_host, AnswerV2, ScratchStore, Slots,
        WAIT_LIMIT,
    };
    use crate::subject::keyed_fixture::KeyedGatewayV1;
    use crate::subject::payload::{CaptureV2, CompositionV2, ExchangeV2};
    use crate::subject::{grant_fixture::record_consent_grants, ACTOR_ENTITY_ID};
    use axum::routing::get;
    use axum::Router;
    use piglor_gateway::local_principal::{
        LocalConsentDraftV1, LocalConsentGrantDraftV1, LocalPrincipalProvisionV1,
    };
    use piglor_gateway::mode_profile::GatewayModeProfileIdV1;
    use piglor_gateway::GatewayOperationV1;
    use pos_core::store::EventStore as _;
    use pos_core::{ErasureContainmentGateV1, ErasureInventoryPersistencePortV1 as _, SeqRange};
    use pos_crypto::consent_grant::ConsentGrantPayloadV1;
    use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
    use pos_runtime::ErasureCoordinatorCompositionV1;
    use pos_store::sqlite::SqliteStore;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::time::Instant;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    /// Only the compositions with a fixture erasure bundle record an erasure identity.
    ///
    /// ADR-136 acceptance test 11 does not apply to the adapter: it never
    /// acts as a key-less root (D21). This test proves that every
    /// composition without a fixture erasure bundle serves a store that
    /// records no erasure identity, under the closed composition, so it has
    /// no ERQ1 to recover. The `authorized-erasure` compositions do record
    /// one; they compose through the `serve` loader, which refuses to start
    /// without the signer credential, so they hold the signer.
    ///
    /// It holds in any environment. On a networked host
    /// `authorized-air-gapped` does not compose: `bind_gateway_mode_v1`
    /// refuses it at predicate 6, `air-gapped-no-route`. The adapter's
    /// existing namespace tests cover the case where it composes.
    #[test]
    fn only_the_erasure_bundle_compositions_record_an_erasure_identity() -> TestResult {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        for (index, composition) in [
            CompositionV2::Open,
            CompositionV2::Authorized,
            CompositionV2::AuthorizedAirGapped,
            CompositionV2::AuthorizedConsented,
            CompositionV2::AuthorizedRooms,
            CompositionV2::AuthorizedErasure,
            CompositionV2::AuthorizedErasureHeld,
            CompositionV2::AuthorizedErasureExpired,
            CompositionV2::AuthorizedErasureClosed,
        ]
        // `authorized-keyed` records one too: `the_keyed_composition_records_an_erasure_identity`.
        .into_iter()
        .enumerate()
        {
            let composed = {
                let _context = runtime.enter();
                compose(composition)
            };
            // `authorized-air-gapped` either does not compose (predicate 6
            // refuses a networked host) or composes a store without an
            // erasure identity; every other composition composes.
            let Some((gateway, store)) = composed else {
                assert!(
                    composition == CompositionV2::AuthorizedAirGapped,
                    "composition {index} is unavailable"
                );
                continue;
            };
            runtime.block_on(gateway.shutdown())?;
            drop(gateway);
            let identity = match &store {
                Some(store) => SqliteStore::open(&store.path_text())?.erasure_store_identity()?,
                None => None,
            };
            assert_eq!(
                identity.is_some(),
                composition.erasure_bundle_expiry().is_some(),
                "composition {index}"
            );
            drop(store);
        }
        Ok(())
    }

    /// Each waiting sub-case gets the whole [`WAIT_LIMIT`], so the case's watchdog has to
    /// stay above it, and a second waiting sub-case would need a larger watchdog.
    #[test]
    fn the_wait_limit_stays_below_the_watchdog_of_the_one_waiting_sub_case() -> TestResult {
        let provider: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../fixtures/conformance/providers/gateway-client-conformance/provider.json"
        ))?;
        let watchdog = provider
            .pointer("/fixture_contracts/positive/watchdog_ms")
            .and_then(serde_json::Value::as_u64)
            .ok_or("the positive case has no watchdog")?;
        assert!(WAIT_LIMIT < Duration::from_millis(watchdog));
        let input: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../fixtures/conformance/inputs/gateway-client-conformance/positive.json"
        ))?;
        let waiting = input["subcases"]
            .as_array()
            .ok_or("the positive case has no sub-cases")?
            .iter()
            .filter(|subcase| {
                subcase["exchanges"]
                    .as_array()
                    .is_some_and(|all| all.iter().any(|exchange| exchange.get("until").is_some()))
            })
            .count();
        assert_eq!(waiting, 1);
        Ok(())
    }

    #[test]
    fn the_keyed_composition_records_an_erasure_identity() -> TestResult {
        let KeyedGatewayV1 {
            gateway,
            store,
            workers,
            runtime,
        } = keyed_gateway().ok_or("the keyed composition is unavailable")?;
        let running = runtime.metrics().num_alive_tasks();
        runtime.block_on(stop_workers(Some(workers)));
        // Both workers end. A task leaves the count just after its handle resolves.
        let patience = Instant::now() + Duration::from_secs(10);
        while runtime.metrics().num_alive_tasks() + 2 > running
            && Instant::now().checked_duration_since(patience).is_none()
        {
            std::thread::yield_now();
        }
        assert!(runtime.metrics().num_alive_tasks() + 2 <= running);
        runtime.block_on(gateway.shutdown())?;
        drop(gateway);
        let identity = SqliteStore::open(&store.path_text())?.erasure_store_identity()?;
        assert!(identity.is_some());
        drop(store);
        drop(runtime);
        Ok(())
    }

    #[test]
    fn a_waiting_exchange_is_sent_again_until_its_deadline() -> TestResult {
        let exchange: ExchangeV2 = serde_json::from_value(serde_json::json!({
            "router": "loopback",
            "method": "GET",
            "path": "/health",
            "expect": {},
            "until": {"pointer": "/state", "value": "complete"},
        }))?;
        let sent = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&sent);
        let service = Router::new().route(
            "/health",
            get(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                async { r#"{"state":"forking"}"# }
            }),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let slots = Slots::default();
        let asked = (&slots, "pos.1");
        // Bounded, so that a loop that ignores the deadline fails instead of hanging.
        let past = runtime.block_on(async {
            let first = answer(service.clone(), &exchange, asked, Instant::now());
            tokio::time::timeout(Duration::from_secs(5), first).await
        })?;
        assert_eq!((past.status, sent.load(Ordering::SeqCst)), (200, 1));
        runtime.block_on(async {
            let deadline = Instant::now() + Duration::from_millis(200);
            answer(service, &exchange, asked, deadline).await;
            assert!(Instant::now() >= deadline);
        });
        assert!(sent.load(Ordering::SeqCst) > 2);
        Ok(())
    }

    #[test]
    fn only_a_well_formed_value_is_captured() {
        let digest = "ab".repeat(32);
        let id = "01JC0GATEWAYF1XTVREACT0R00";
        let mut slots = Slots::default();
        let receipt = serde_json::json!({
            "request_id": id,
            "bound_inputs": {"execution_profile": digest},
        });
        slots.capture(Some(CaptureV2::Preview), Some(&receipt));
        assert_eq!(slots.value("{preview}"), id);
        assert_eq!(slots.value("{profile_digest}"), digest);
        let malformed = serde_json::json!({
            "request_id": digest,
            "bound_inputs": {"execution_profile": "AB".repeat(32)},
        });
        slots.capture(Some(CaptureV2::Preview), Some(&malformed));
        assert_eq!(slots.captured(), Vec::new());
    }

    #[test]
    fn a_selected_body_compares_only_the_members_it_names() {
        let observed = serde_json::json!({
            "status": 200,
            "body": {"json": {"state": "complete", "result": {"digest": "aa"}, "id": "x"}},
        });
        let expect = serde_json::json!({
            "status": 200,
            "body": {"selected": {"/state": "admitted", "/result/digest": "bb", "/absent": null}},
        });
        assert_eq!(
            compared(observed.clone(), &expect),
            serde_json::json!({
                "status": 200,
                "body": {"selected": {"/state": "complete", "/result/digest": "aa"}},
            })
        );
        let none = serde_json::json!({"status": 200, "body": {"selected": {}}});
        assert_eq!(compared(observed.clone(), &none), observed);
        let whole = serde_json::json!({"status": 200, "body": {"json": {}}});
        assert_eq!(compared(observed.clone(), &whole), observed);
        let text = serde_json::json!({"status": 200, "body": "non-json"});
        assert_eq!(compared(text.clone(), &expect), text);
    }

    #[test]
    fn a_waiting_exchange_settles_only_on_its_value() -> TestResult {
        let exchange: ExchangeV2 = serde_json::from_value(serde_json::json!({
            "router": "loopback",
            "method": "GET",
            "path": "/health",
            "expect": {},
            "until": {"pointer": "/state", "value": "complete"},
        }))?;
        let answer = |body: &str| AnswerV2 {
            status: 200,
            cache_control: None,
            bytes: body.as_bytes().to_vec(),
        };
        assert!(settled(&exchange, &answer(r#"{"state":"complete"}"#)));
        assert!(!settled(&exchange, &answer(r#"{"state":"forking"}"#)));
        assert!(!settled(&exchange, &answer("no JSON")));
        let refused = AnswerV2 {
            status: 404,
            ..answer("{}")
        };
        assert!(settled(&exchange, &refused));
        Ok(())
    }

    #[test]
    fn a_scratch_store_removes_its_files() -> Result<(), Box<dyn std::error::Error>> {
        let store = ScratchStore::new();
        let path = store.path.clone();
        assert_eq!(std::path::Path::new(&store.path_text()), path.as_path());
        assert!(path.starts_with(std::env::temp_dir()));
        std::fs::write(&path, b"store")?;
        let mut journal = path.clone().into_os_string();
        journal.push("-wal");
        std::fs::write(&journal, b"journal")?;
        let directory = store.directory();
        std::fs::create_dir(&directory)?;
        std::fs::write(directory.join("credential"), b"credential")?;
        drop(store);
        assert!(!path.exists());
        assert!(!std::path::Path::new(&journal).exists());
        assert!(!directory.exists());
        Ok(())
    }

    /// The fixture records each grant with the Fork permission its draft names, into a
    /// store provisioned as `serve` provisions it.
    #[test]
    fn recorded_grants_carry_the_draft_fork_permission() -> TestResult {
        let actor = entity(ACTOR_ENTITY_ID).ok_or("the actor")?;
        let principal = fixture_principal().ok_or("the principal")?;
        let grant = |purpose: &str, categories: &str, fork_permitted| LocalConsentGrantDraftV1 {
            purpose: purpose.to_owned(),
            data_categories: vec![categories.to_owned()],
            export_permitted: false,
            fork_permitted,
        };
        let consent = LocalConsentDraftV1 {
            subject: actor,
            grantee: actor,
            grants: vec![
                grant("operation", "timeline", true),
                grant("operation", "society.signal", false),
                grant("action", "world.action.v1", true),
            ],
        };
        let provision = LocalPrincipalProvisionV1::try_new_provisioned(
            &principal,
            [actor],
            vec![
                GatewayOperationV1::CREATE_TIMELINE,
                GatewayOperationV1::APPEND_SIGNAL,
                GatewayOperationV1::SUBMIT_WORLD_ACTION,
                GatewayOperationV1::READ_SESSION,
            ],
            Some(&consent),
            None,
        )?;
        let store = ScratchStore::new();
        let mut host = store_host(&store, &ErasureCoordinatorCompositionV1::closed())
            .ok_or("the store host")?;
        bind_mode(&mut host, GatewayModeProfileIdV1::Local, None).ok_or("the mode binding")?;
        drop(host);
        provision_phase(&store, &provision).ok_or("the first phase")?;
        record_consent_grants(&store.path_text(), &consent).ok_or("the grants record")?;
        let mut reader = SqliteStore::open(&store.path_text())?;
        reader.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
        let recorded = reader
            .read(local_principal_consent_timeline(), SeqRange::all())?
            .iter()
            .map(|event| {
                ConsentGrantPayloadV1::from_bytes(event.payload.as_slice())
                    .map(|grant| grant.policy().fork_permitted)
            })
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(recorded, [true, false, true]);
        Ok(())
    }
}
