//! The world bodies document, the `WBD1` record, the provisioning command and
//! the start-up read.

use std::{
    fmt::Debug,
    sync::{Arc, Mutex, PoisonError},
};

use axum::http::StatusCode;
use piglor_ledger::LedgerView;
use pos_core::{ConsentAuthority, ErasureGate, PrincipalRefV1};
use pos_runtime::{ErasureCoordinatorCompositionV1, PluginRegistry};
use pos_store::{sqlite::SqliteStore, StoreConfig};

use super::*;
use crate::{
    decision_preview::tests::send,
    executor::decision_preview::tests::{actor, PRINCIPAL},
    host_timelines::HostTimelinesV1,
    local_principal::{local_gateway_serving, provision_on_host, LocalPrincipalProvisionV1},
    mode_profile::{bind_test_store, test_attach_host, test_binding, GatewayModeProfileIdV1},
    router,
    simulated_action::InstalledActionCatalogueV1,
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    AppState, Gateway, GatewayOperationV1, LedgerWriteMode,
};
use pos_local_erasure_loader::local_principal::derived_timeline;

fn must<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        use std::io::Write as _;
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

/// The canonical text of the `n`th test body.
fn body(n: u128) -> String {
    Ulid::from_parts(0, n).to_string()
}

fn entities(count: u128) -> Vec<EntityId> {
    (1..=count)
        .map(|n| EntityId::from_ulid(Ulid::from_parts(0, n)))
        .collect()
}

fn document_of(texts: &[String]) -> String {
    let list = texts
        .iter()
        .map(|text| format!("\"{text}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!("schema_version = 1\nbodies = [{list}]\n")
}

fn document(count: u128) -> String {
    document_of(&(1..=count).map(body).collect::<Vec<_>>())
}

fn parsed(text: &str) -> Result<Vec<EntityId>, WorldBodiesErrorV1> {
    parse_world_bodies_document(text)
}

/// The CBOR array `[magic, version, texts]` as bytes.
fn raw(magic: &str, version: u64, texts: &[String]) -> Vec<u8> {
    let mut bytes = Vec::new();
    must(ciborium::into_writer(&(magic, version, texts), &mut bytes));
    bytes
}

/// A directory and the path of a `SQLite` store in it.
struct Store {
    directory: tempfile::TempDir,
    path: String,
}

fn store() -> Store {
    let directory = must(tempfile::tempdir());
    let path = must(
        directory
            .path()
            .join("gateway.db")
            .to_str()
            .map(str::to_owned)
            .ok_or("temporary path is not UTF-8"),
    );
    Store { directory, path }
}

/// A store bound to the Local mode, as the first `serve` leaves it.
fn bound() -> Store {
    let store = store();
    must(bind_test_store(
        &mut must(SqliteStore::open(&store.path)),
        GatewayModeProfileIdV1::Local,
    ));
    store
}

fn host(path: &str) -> ErasureExecutionHostV1 {
    must(open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: path.to_owned(),
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    ))
}

/// A host that writes as the offline writer of the store's binding.
fn writer(path: &str) -> ErasureExecutionHostV1 {
    let mut host = host(path);
    must(crate::mode_profile::attach_offline_writer_v1(
        host.gateway_mode_binding(),
    ));
    host
}

fn provision(path: &str, text: &str) -> io::Result<()> {
    provision_world_bodies_on_host(&mut host(path), text)
}

fn recorded(path: &str) -> io::Result<Vec<EntityId>> {
    recorded_world_bodies(&mut host(path))
}

fn timeline_recorded(path: &str) -> bool {
    must(
        host(path)
            .command_sender()
            .and_then(|mut commands| commands.records_timeline(world_bodies_timeline())),
    )
}

fn events(path: &str) -> Vec<Event> {
    let mut host = host(path);
    must(host.read_sender().and_then(|mut reads| {
        reads.read_bounded(world_bodies_timeline(), SeqRange::all(), read_bounds())
    }))
}

/// Open the Timeline by its identity, as the command does.
fn open_timeline(path: &str) {
    drop(must(writer(path).command_sender().and_then(
        |mut commands| {
            commands.open_root_timeline(world_bodies_timeline(), WORLD_BODIES_TIMELINE_NAME)
        },
    )));
}

/// Append `count` Events of `event_type` with `payload` to the Timeline,
/// opening it first.
pub(crate) fn append_raw(path: &str, count: usize, (event_type, payload): (&str, &[u8])) {
    open_timeline(path);
    let timeline = world_bodies_timeline();
    let draft = EventDraft::new(
        EntityId::from_ulid(timeline.inner()),
        Kind::new(event_type),
        CanonicalBytes::from_vec(payload.to_vec()),
    );
    let drafts = vec![draft; count];
    drop(must(writer(path).command_sender().and_then(
        |mut commands| commands.append_bounded(timeline, &drafts, u64::MAX),
    )));
}

#[test]
fn the_constants_are_pinned() {
    assert_eq!(WORLD_BODIES_EVENT_TYPE_V1, "gateway.world-bodies.v1");
    assert_eq!(WORLD_BODIES_TIMELINE_NAME, "world-bodies");
    assert_eq!(MAX_WORLD_BODIES, 256);
    assert_eq!(
        u64::try_from(MAX_SCANNED_EVENTS),
        Ok(MAX_EVENTS_PER_TIMELINE)
    );
    assert_eq!(MAX_RECORD_BYTES, 7_178);
    assert_eq!(encode_world_bodies(&entities(256)).len(), MAX_RECORD_BYTES);
    assert_eq!(
        world_bodies_timeline(),
        derived_timeline("pigloros gateway world bodies timeline v1")
    );
}

#[test]
fn the_timeline_is_a_host_timeline_once() {
    let roots = HostTimelinesV1::new(None).roots();
    let occurrences = roots
        .iter()
        .filter(|root| **root == world_bodies_timeline())
        .count();
    assert_eq!(occurrences, 1);
    assert!(HostTimelinesV1::new(None).contains(world_bodies_timeline()));
}

#[test]
fn a_document_holds_one_to_256_bodies() {
    assert_eq!(parsed(&document(0)), Err(WorldBodiesErrorV1::Document));
    assert_eq!(parsed(&document(1)), Ok(entities(1)));
    assert_eq!(parsed(&document(256)), Ok(entities(256)));
    assert_eq!(parsed(&document(257)), Err(WorldBodiesErrorV1::Document));
}

#[test]
fn a_document_lists_distinct_bodies_in_any_order() {
    let unsorted = document_of(&[body(3), body(1), body(2)]);
    assert_eq!(parsed(&unsorted), Ok(entities(3)));
    let duplicate = document_of(&[body(1), body(1)]);
    assert_eq!(parsed(&duplicate), Err(WorldBodiesErrorV1::Document));
    let mut padded = (1..=256).map(body).collect::<Vec<_>>();
    padded.push(body(256));
    assert_eq!(
        parsed(&document_of(&padded)),
        Err(WorldBodiesErrorV1::Document)
    );
}

#[test]
fn a_document_names_canonical_upper_case_ulids() {
    for text in [
        body(10).to_lowercase(),
        "not-a-ulid".to_owned(),
        String::new(),
        body(1)[1..].to_owned(),
        format!("{}0", body(1)),
        "Z".repeat(26),
    ] {
        assert_eq!(
            parsed(&document_of(std::slice::from_ref(&text))),
            Err(WorldBodiesErrorV1::Document),
            "{text}"
        );
    }
}

#[test]
fn a_document_is_closed_and_versioned() {
    let list = format!("bodies = [\"{}\"]", body(1));
    for text in [
        format!("schema_version = 1\nextra = 1\n{list}"),
        format!("schema_version = 0\n{list}"),
        format!("schema_version = 2\n{list}"),
        format!("schema_version = -1\n{list}"),
        format!("schema_version = \"1\"\n{list}"),
        format!("{list}\n"),
        "schema_version = 1\n".to_owned(),
        "schema_version = 1\nbodies = \"x\"\n".to_owned(),
        "schema_version = 1\nbodies = [\n".to_owned(),
        String::new(),
    ] {
        assert_eq!(parsed(&text), Err(WorldBodiesErrorV1::Document), "{text}");
    }
    assert_eq!(
        parsed(&format!("schema_version = 1\n{list}")),
        Ok(entities(1))
    );
}

#[test]
fn the_record_is_the_deterministic_cbor_of_its_bodies() {
    let mut expected = vec![0x83, 0x64, b'W', b'B', b'D', b'1', 0x01, 0x81, 0x78, 0x1a];
    expected.extend_from_slice(body(1).as_bytes());
    assert_eq!(encode_world_bodies(&entities(1)), expected);
    assert_eq!(
        encode_world_bodies(&[]),
        [0x83, 0x64, b'W', b'B', b'D', b'1', 0x01, 0x80]
    );
}

#[test]
fn the_record_array_head_grows_with_its_length() {
    for (count, head) in [
        (23, vec![0x80 + 23]),
        (24, vec![0x98, 24]),
        (255, vec![0x98, 255]),
        (256, vec![0x99, 1, 0]),
    ] {
        let bytes = encode_world_bodies(&entities(count));
        assert_eq!(bytes[7..7 + head.len()], head[..], "{count}");
        assert_eq!(
            bytes.len(),
            7 + head.len() + usize::try_from(count).map_or(0, |count| count * 28)
        );
    }
}

#[test]
fn the_record_round_trips() {
    for count in [1, 2, 23, 24, 255, 256] {
        let bodies = entities(count);
        assert_eq!(
            decode_world_bodies(&encode_world_bodies(&bodies)),
            Ok(bodies)
        );
    }
}

#[test]
fn a_record_that_is_not_canonical_is_refused() {
    let one = vec![body(1)];
    let canonical = raw("WBD1", 1, &one);
    let mut trailing = canonical.clone();
    trailing.push(0);
    let mut wide_head = vec![
        0x83, 0x64, b'W', b'B', b'D', b'1', 0x01, 0x98, 0x01, 0x78, 0x1a,
    ];
    wide_head.extend_from_slice(body(1).as_bytes());
    let mut indefinite = vec![0x83, 0x64, b'W', b'B', b'D', b'1', 0x01, 0x9f, 0x78, 0x1a];
    indefinite.extend_from_slice(body(1).as_bytes());
    indefinite.push(0xff);
    let mut four = Vec::new();
    must(ciborium::into_writer(
        &("WBD1", 1_u64, &one, 0_u8),
        &mut four,
    ));
    let many = (1..=257).map(body).collect::<Vec<_>>();
    for payload in [
        raw("WBD1", 1, &[body(2), body(1)]),
        raw("WBD1", 1, &[body(1), body(1)]),
        raw("WBD1", 1, &[body(10).to_lowercase()]),
        raw("WBD1", 1, &[]),
        raw("WBD1", 1, &many),
        raw("WBD2", 1, &one),
        raw("WBD1", 2, &one),
        raw("WBD1", 0, &one),
        trailing,
        wide_head,
        indefinite,
        four,
        vec![0xff],
        Vec::new(),
    ] {
        assert_eq!(
            decode_world_bodies(&payload),
            Err(WorldBodiesErrorV1::Record),
            "{payload:?}"
        );
    }
    assert_eq!(decode_world_bodies(&canonical), Ok(entities(1)));
}

#[test]
fn a_store_with_no_record_has_no_bodies() {
    let store = bound();
    assert_eq!(must(recorded(&store.path)), []);
    assert!(!timeline_recorded(&store.path));
}

#[test]
fn a_recorded_timeline_without_events_has_no_bodies() {
    let store = bound();
    open_timeline(&store.path);
    assert!(timeline_recorded(&store.path));
    assert_eq!(must(recorded(&store.path)), []);
}

#[test]
fn provisioning_records_one_event_and_the_latest_wins() {
    let store = bound();
    must(provision(&store.path, &document(2)));
    assert_eq!(must(recorded(&store.path)), entities(2));
    must(provision(&store.path, &document(3)));
    assert_eq!(must(recorded(&store.path)), entities(3));
    must(provision(&store.path, &document(2)));
    assert_eq!(must(recorded(&store.path)), entities(2));
    let recorded_events = events(&store.path);
    assert_eq!(recorded_events.len(), 3);
    assert!(recorded_events
        .iter()
        .all(|event| event.event_type.as_str() == WORLD_BODIES_EVENT_TYPE_V1));
    assert_eq!(
        recorded_events[2].payload.as_slice(),
        encode_world_bodies(&entities(2))
    );
}

#[test]
fn a_record_that_does_not_decode_fails_the_read_closed() {
    for (event_type, payload) in [
        (WORLD_BODIES_EVENT_TYPE_V1, vec![0xff]),
        (
            WORLD_BODIES_EVENT_TYPE_V1,
            raw("WBD1", 1, &[body(2), body(1)]),
        ),
        ("other", encode_world_bodies(&entities(1))),
    ] {
        let store = bound();
        append_raw(&store.path, 1, (event_type, &payload));
        let error = recorded(&store.path).err();
        assert_eq!(
            error.map(|error| error.to_string()),
            Some(WorldBodiesErrorV1::Record.to_string()),
            "{event_type}"
        );
    }
}

#[test]
fn only_the_latest_record_is_decoded() {
    let store = bound();
    append_raw(&store.path, 1, (WORLD_BODIES_EVENT_TYPE_V1, &[0xff]));
    must(provision(&store.path, &document(2)));
    assert_eq!(must(recorded(&store.path)), entities(2));
}

#[test]
fn an_unbound_store_or_an_invalid_document_writes_nothing() {
    let unbound = store();
    assert!(provision(&unbound.path, &document(1)).is_err());
    assert!(!timeline_recorded(&unbound.path));
    let store = bound();
    for text in [document(0), document(257), String::new()] {
        let error = must(provision(&store.path, &text).err().ok_or("accepted"));
        assert_eq!(error.to_string(), WorldBodiesErrorV1::Document.to_string());
    }
    assert!(!timeline_recorded(&store.path));
}

#[test]
fn a_full_timeline_is_refused_and_appends_no_event() {
    let store = bound();
    append_raw(&store.path, 10_000, ("seed.v1", b""));
    let error = must(provision(&store.path, &document(1)).err().ok_or("accepted"));
    assert_eq!(error.to_string(), WorldBodiesErrorV1::Full.to_string());
    assert_eq!(events(&store.path).len(), 10_000);
}

#[test]
fn the_last_free_slot_takes_a_record_the_read_still_scans() {
    let store = bound();
    append_raw(&store.path, 9_999, ("seed.v1", b""));
    must(provision(&store.path, &document(256)));
    assert_eq!(events(&store.path).len(), 10_000);
    assert_eq!(must(recorded(&store.path)), entities(256));
}

const UNIT: &str =
    include_str!("../../../../deploy/systemd/piglor-gateway-world-bodies-provision.service");

#[test]
fn the_shipped_unit_stops_the_gateway_and_loads_only_the_world_bodies_credential() {
    let lines = UNIT.lines().collect::<Vec<_>>();
    for line in [
        "Conflicts=piglor-gateway.service",
        "Before=piglor-gateway.service",
        "Type=oneshot",
        "ReadWritePaths=/var/lib/pigloros",
        "ExecStart=/usr/bin/piglor-gateway provision-world-bodies /var/lib/pigloros/gateway.db",
    ] {
        assert!(lines.contains(&line), "{line}");
    }
    let credentials = lines
        .iter()
        .copied()
        .filter(|line| line.starts_with("LoadCredential"))
        .collect::<Vec<_>>();
    assert_eq!(
        credentials,
        ["LoadCredentialEncrypted=pigloros.world-bodies:/etc/credstore.encrypted/pigloros.world-bodies.cred"]
    );
}

#[cfg(target_os = "linux")]
mod credentials {
    use std::path::PathBuf;

    use super::*;
    use crate::{
        local_erasure_signing_fixture::credential_directory, mode_profile::GatewayModeStoreLockV1,
    };

    fn directory(store: &Store, files: &[(&str, &[u8])]) -> PathBuf {
        must(credential_directory(
            &store.directory.path().join("credentials"),
            files,
        ))
    }

    fn provision_from(store: &Store, files: &[(&str, &[u8])]) -> io::Result<()> {
        provision_world_bodies_from_credentials(&store.path, &directory(store, files))
    }

    #[test]
    fn the_credential_document_is_recorded() {
        let store = bound();
        let text = document(3);
        must(provision_from(
            &store,
            &[(WORLD_BODIES_CREDENTIAL_NAME, text.as_bytes())],
        ));
        assert_eq!(must(recorded(&store.path)), entities(3));
    }

    #[test]
    fn another_credential_set_or_an_unreadable_document_writes_nothing() {
        let text = document(1);
        let valid = text.as_bytes();
        for files in [
            vec![
                (WORLD_BODIES_CREDENTIAL_NAME, valid),
                ("pigloros.other", valid),
            ],
            vec![("pigloros.other", valid)],
            vec![(WORLD_BODIES_CREDENTIAL_NAME, &[0xff, 0xfe][..])],
            vec![(
                WORLD_BODIES_CREDENTIAL_NAME,
                b"schema_version = 2".as_slice(),
            )],
        ] {
            let store = bound();
            assert!(provision_from(&store, &files).is_err());
            assert!(!timeline_recorded(&store.path));
        }
    }

    #[test]
    fn an_unbound_store_or_a_held_lock_writes_nothing() {
        let text = document(1);
        let files = [(WORLD_BODIES_CREDENTIAL_NAME, text.as_bytes())];
        let unbound = store();
        assert!(provision_from(&unbound, &files).is_err());
        assert!(!timeline_recorded(&unbound.path));
        let locked = bound();
        let lock = must(GatewayModeStoreLockV1::exclusive(&locked.path));
        assert!(provision_from(&locked, &files).is_err());
        drop(lock);
        assert!(!timeline_recorded(&locked.path));
    }

    #[test]
    fn a_store_with_an_erasure_identity_needs_the_trust_credentials() {
        let store = bound();
        must(crate::local_principal::provision_erasure_host_timeline(
            &store.path,
        ));
        let text = document(1);
        let error = provision_from(&store, &[(WORLD_BODIES_CREDENTIAL_NAME, text.as_bytes())]);
        assert_eq!(
            must(error.err().ok_or("accepted")).to_string(),
            "the local erasure credentials are unavailable or invalid"
        );
        assert!(!timeline_recorded(&store.path));
    }
}

/// A catalogue that records the bodies it is configured with.
#[derive(Default)]
struct Recording(Mutex<Vec<Vec<EntityId>>>);

impl Recording {
    fn seen(&self) -> Vec<Vec<EntityId>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl InstalledActionCatalogueV1 for Recording {
    fn world_action_registry(
        &self,
        _registration_profile_id: &str,
        bodies: &[EntityId],
        _consent: ConsentAuthority,
        _gate: Arc<dyn ErasureGate>,
    ) -> Result<Option<Arc<PluginRegistry>>, pos_runtime::RuntimeError> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(bodies.to_vec());
        Ok(None)
    }
}

/// A bound store that records the Local Principal.
fn provisioned() -> Store {
    let store = bound();
    let principal = must(PrincipalRefV1::try_new(PRINCIPAL, "local"));
    let grants = [GatewayOperationV1::READ_EVENTS];
    let provision = must(LocalPrincipalProvisionV1::try_new(
        &principal,
        [must(actor())],
        grants,
    ));
    must(provision_on_host(&mut host(&store.path), &provision));
    store
}

fn serving(path: &str, catalogue: &Recording) -> io::Result<Gateway> {
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    let mut gateway = local_gateway_serving(
        test_attach_host(host(path), &binding),
        None,
        &binding,
        |gateway, bodies, gate| {
            let profile_id = binding.registration_profile_id();
            gateway.with_simulated_actions(catalogue, profile_id, bodies, gate)
        },
    )?;
    gateway.store.lift_deadlines_for_test();
    Ok(gateway)
}

#[tokio::test]
async fn serve_passes_the_recorded_bodies_to_the_catalogue() {
    let store = provisioned();
    let catalogue = Recording::default();
    for text in [None, Some(document(2)), Some(document(3))] {
        if let Some(text) = text {
            must(provision(&store.path, &text));
        }
        must(must(serving(&store.path, &catalogue)).shutdown().await);
    }
    assert_eq!(catalogue.seen(), [Vec::new(), entities(2), entities(3)]);
}

#[tokio::test]
async fn serve_refuses_to_start_on_a_record_that_does_not_decode() {
    let store = provisioned();
    append_raw(&store.path, 1, (WORLD_BODIES_EVENT_TYPE_V1, &[0xff]));
    let catalogue = Recording::default();
    let refusal = serving(&store.path, &catalogue).err();
    assert_eq!(
        refusal.map(|error| error.to_string()),
        Some(WorldBodiesErrorV1::Record.to_string())
    );
    assert!(catalogue.seen().is_empty());
}

#[tokio::test]
async fn no_client_route_reaches_the_world_bodies_timeline() {
    let store = provisioned();
    must(provision(&store.path, &document(1)));
    let gateway = must(serving(&store.path, &Recording::default()));
    let app = router(AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    });
    let uri = format!("/v1/timelines/{}/events", world_bodies_timeline());
    let (status, problem) = must(send(&app, "GET", &uri, None, None).await);
    assert_eq!(
        (status, problem["code"].clone()),
        (
            StatusCode::NOT_FOUND,
            serde_json::json!("not-found-or-unavailable")
        )
    );
    must(gateway.shutdown().await);
    drop(gateway);
}
