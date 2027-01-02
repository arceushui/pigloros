//! The resident keys of a serving Gateway: its start, person keys, erasures
//! and the repeat after an older database.

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io;
use std::num::NonZeroU64;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use piglor_ledger::LedgerView;
use pos_core::{
    local_erasure_request_v1, EntityId, ErasureInventoryPersistencePortV1 as _, ErasureReferenceV1,
    EventId, GatewayRevisionKeyV1, GatewayRevisionKindV1, Hash, PersonKeyColumnV1, PersonKeyRefV1,
    PersonRecordRefV1, PersonSealErrorV1, PersonSealPortV1, PersonSealSessionV1, PersonTickRefV1,
    PersonTickRowRefV1, PersonTickTableV1, ResidentDestructionReasonV1, ResidentEndCauseV1,
    ResidentErasureClassV1, ResidentErasureIdentityV1, ResidentFileNoteV1, ResidentHolderV1,
    ResidentKeyAssignmentV1, ResidentKeyFilePortV1 as _, ResidentKeyRemovalErrorV1,
    ResidentKeyRowV1, ResidentKeyStateV1, ResidentKeyStoreErrorV1, ResidentKeyStorePortV1,
    ResidentNotedFileV1, ResidentPersonDestructionV1, ResidentPersonKeyRemovalV1,
    ResidentPersonRowErrorV1, ResidentPersonRowKeyV1, ResidentRoleV1, ResidentStartFactsV1,
    ResidentStartQueryV1, ResidentStoredErasureV1, TimelineId, WallTime,
};
use pos_crypto::person_record::PersonRowV1;
use pos_crypto::resident::authorization::resident_log_entry_authorization;
use pos_crypto::resident::key_file::{
    ResidentDeletionV1, ResidentFirstHeldV1, ResidentKeyFileV1, ResidentLogEntryV1,
};
use pos_crypto::resident::keys::ResidentRecoveryPairV1;
use pos_crypto::resident::text::ResidentSignerTextV1;
use pos_resident_keys::{
    resident_start_query, ResidentFileFactsV1, ResidentFileStateV1, ResidentKeyConfigV1,
    ResidentKeyErrorV1, ResidentKeyHolder, ResidentLogFactV1, ResidentRegistryActionV1,
    ResidentStartLeftV1, ResidentStartRefusalV1,
};
use pos_runtime::{
    ErasureCoordinatorCompositionV1, ErasureExecutionHostV1, LocalErasureSubmitErrorV1,
};
use pos_store::memory::MemoryStore;
use pos_store::sqlite::SqliteStore;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::time::Instant;
use tower::ServiceExt as _;
use ulid::Ulid;
use zeroize::Zeroizing;

use super::gate::open_while_repeating;
use super::start::{
    announce, change_person_row, in_host_store, key_config, left_line, open_waiting, read_key_file,
    record_line, refuse_permission_ends, ResidentSourceV1,
};
use super::task::{
    detached, in_executor, keep_resident_keys, number_noted_for, refusal_of, PlaceJobV1,
    ResidentPlaceRunnerV1,
};
use super::{
    prepare_resident_serve, refused_keys, removal_error, RefusedKeyV1, ResidentKeysV1,
    ResidentPathsV1, ResidentPersonKeyErrorV1, ResidentServeErrorV1,
};
use crate::authorization::GatewayOperationV1;
use crate::http::{router, spectator_router, AppState, PROTECTED_ROUTES};
use crate::local_erasure_composition::tests::{actor, erasure_world_granting, other_actor, World};
use crate::local_erasure_composition::{
    LocalErasureDriverTaskV1, LocalErasureServeV1, LocalErasureStartV1, LocalErasureTriggerV1,
};
use crate::local_erasure_signing_fixture::{TestResult, SIGNER_SEED};
use crate::local_fork_service::tests::{
    bind_payload, managed_credentials_for_test, provision_current_peer_for_test, rejected, request,
    start_managed_for_test, BIND_OK,
};
use crate::local_principal::local_gateway;
use crate::mode_profile::{
    attach_offline_writer_v1, bind_test_store, test_binding, GatewayModeBindingV1,
    GatewayModeProfileIdV1,
};
use crate::operation::ACTOR_ENTITY_HEADER;
use crate::resident_keys::status_file::{ResidentErasureRefusalV1, ResidentRefusedKeysV1};
use crate::resident_keys::terminal::ResidentTerminalV1;
use crate::resident_keys::{
    ResidentHostCommandV1, ResidentHostV1, ResidentKeyCommandV1, ResidentStoppedCommandV1,
};
use crate::telemetry::tests::series;
use crate::{Gateway, LedgerWriteMode};

/// The file key of the test hosts.
const KEY: [u8; 32] = [0x9a; 32];
const CREDENTIAL: &str = "pigloros.resident-keys";
/// How often the served driver and key upkeep run.
const TICK: Duration = Duration::from_millis(20);

/// Wait until `$met` holds, for at most a minute.
macro_rules! eventually {
    ($what:literal, $met:expr_2021) => {{
        let deadline = Instant::now() + Duration::from_mins(1);
        while !$met {
            if Instant::now() > deadline {
                return Err($what.into());
            }
            tokio::time::sleep(TICK).await;
        }
    }};
}

mod consents;
mod inference;
mod rooms;

fn private(parent: Option<&str>) -> TestResult<TempDir> {
    let directory = match parent {
        Some(parent) => tempfile::tempdir_in(parent)?,
        None => tempfile::tempdir()?,
    };
    fs::set_permissions(directory.path(), Permissions::from_mode(0o700))?;
    Ok(directory)
}

fn credential(directory: &Path, bytes: &[u8]) -> TestResult {
    let path = directory.join(CREDENTIAL);
    fs::write(&path, bytes)?;
    fs::set_permissions(path, Permissions::from_mode(0o400))?;
    Ok(())
}

fn text(path: &Path) -> TestResult<String> {
    Ok(path.to_str().ok_or("a path that isn't UTF-8")?.to_owned())
}

/// A terminal that types the private recovery key.
struct Typing(String);

impl ResidentTerminalV1 for Typing {
    fn show(&mut self, _text: &str) -> io::Result<()> {
        Ok(())
    }

    fn read_hidden(&mut self, _prompt: &str) -> io::Result<Zeroizing<String>> {
        Ok(Zeroizing::new(self.0.clone()))
    }
}

/// A host with Local erasure, a Timeline of the fixture actor and resident
/// keys switched on.
struct Host {
    world: World,
    /// The key file's directory.
    state: TempDir,
    /// The status file and the binding note.
    other: TempDir,
    /// The credential directory of the stopped commands.
    commands: TempDir,
    /// The second place, on another file system.
    place: TempDir,
}

impl Host {
    fn new() -> TestResult<Self> {
        let host = Self::switched_off()?;
        host.command(&["switch-on", &host.world.fixture.path])?;
        Ok(host)
    }

    /// A host whose resident keys were never switched on.
    fn switched_off() -> TestResult<Self> {
        let world = erasure_world_granting(&[
            GatewayOperationV1::CREATE_TIMELINE,
            GatewayOperationV1::READ_EVENTS,
            GatewayOperationV1::REQUEST_ERASURE,
            GatewayOperationV1::READ_ERASURE,
            GatewayOperationV1::CREATE_PREFERENCE,
            GatewayOperationV1::READ_PREFERENCE,
            GatewayOperationV1::CREATE_OPTION_SPEC,
            GatewayOperationV1::READ_OPTION_SPEC,
        ])?;
        Self::hosting(world)
    }

    /// The switched-off host over `world`, in which the fixture actor owns a
    /// Timeline.
    fn hosting(world: World) -> TestResult<Self> {
        {
            let mut host = world.host(&ErasureCoordinatorCompositionV1::closed())?;
            host.command_sender()?
                .create_owned_timeline("owned", actor()?)?;
        }
        Self::over(world)
    }

    /// A host over `world` whose resident keys are still switched off.
    fn over(world: World) -> TestResult<Self> {
        let host = Self {
            world,
            state: private(None)?,
            other: private(None)?,
            commands: private(None)?,
            place: private(Some("/dev/shm"))?,
        };
        credential(host.commands.path(), &KEY)?;
        Ok(host)
    }

    /// Set up a backup to the second place, and return the private recovery
    /// key.
    fn back_up(&self) -> TestResult<String> {
        let table = fs::read_to_string("/proc/self/mountinfo")?;
        let source = table
            .lines()
            .rev()
            .filter_map(|line| line.split_once(" - "))
            .find(|(before, _)| before.split(' ').nth(4) == Some("/dev/shm"))
            .and_then(|(_, after)| after.split(' ').nth(1))
            .ok_or("no /dev/shm mount")?;
        let pair = ResidentRecoveryPairV1::generate()?;
        self.command(&[
            "set-up-backup",
            &self.world.fixture.path,
            &pair.public_key.to_text(),
            &text(self.place.path())?,
            source,
            "/dev/shm",
        ])?;
        Ok(pair.private_text.to_string())
    }

    fn command(&self, arguments: &[&str]) -> TestResult {
        self.report(arguments).map(drop)
    }

    /// Run a stopped command, and return what it reports.
    fn report(&self, arguments: &[&str]) -> TestResult<String> {
        let arguments: Vec<String> = arguments.iter().map(ToString::to_string).collect();
        let paths = self.paths();
        let outcome = ResidentStoppedCommandV1::parse(&arguments)?.execute(
            &ResidentHostV1 {
                credential_directory: self.commands.path(),
                state_directory: self.state.path(),
                status_file: &paths.status_file,
                binding_note: &paths.binding_note,
            },
            WallTime::now(),
        )?;
        Ok(outcome.report)
    }

    /// The database of the stopped host.
    fn store(&self) -> TestResult<SqliteStore> {
        let mut store = SqliteStore::open(&self.world.fixture.path)?;
        attach_offline_writer_v1(&mut store)?;
        Ok(store)
    }

    fn row(&self, key_id: [u8; 16]) -> TestResult<Option<ResidentKeyRowV1>> {
        Ok(self.store()?.resident_key(key_id)?)
    }

    /// Whether the copy at the second place is of the key file as it is.
    fn copied(&self) -> TestResult<bool> {
        let file = self.key_file()?;
        let confirmed = file.host.confirmed_copy.map(|copy| copy.number);
        Ok(confirmed == Some(file.shared.number))
    }

    /// Lose the key file, restore it from the copy at the second place with
    /// the private recovery key, and drop the keys made ahead of time, which
    /// the database doesn't know.
    fn restore(&self, private_key: String) -> TestResult {
        let backup = self.key_file()?.host.backup.ok_or("no backup")?;
        let signer = ResidentSignerTextV1 {
            holder: ResidentHolderV1::Gateway,
            checking_key: backup.signing_seed.checking_key(),
        }
        .to_text();
        fs::remove_file(self.key_file_path())?;
        let database = &self.world.fixture.path;
        let place = text(self.place.path())?;
        let words = ["restore", database, &place, &signer, "none"].map(str::to_owned);
        let ResidentKeyCommandV1::Host(ResidentHostCommandV1::Restore(command)) =
            ResidentKeyCommandV1::parse(&words)?
        else {
            return Err("not a restore".into());
        };
        let paths = self.paths();
        command.execute(
            &ResidentHostV1 {
                credential_directory: self.commands.path(),
                state_directory: self.state.path(),
                status_file: &paths.status_file,
                binding_note: &paths.binding_note,
            },
            Some(&mut Typing(private_key)),
            WallTime::now(),
        )?;
        let store = self.store()?;
        let mut unknown = 0;
        for entry in &self.key_file()?.shared.keys {
            unknown += usize::from(store.resident_key(entry.key.id())?.is_none());
        }
        drop(store);
        self.command(&["confirm-database", database, &unknown.to_string()])
    }

    fn paths(&self) -> ResidentPathsV1 {
        ResidentPathsV1 {
            state_directory: self.state.path().to_path_buf(),
            status_file: self.other.path().join("resident-keys.status.v1"),
            binding_note: self.other.path().join("resident-keys.credential"),
        }
    }

    fn status(&self) -> String {
        fs::read_to_string(self.paths().status_file).unwrap_or_default()
    }

    /// The status that holds `line`, once one does. A running Gateway takes
    /// the file away while it changes what it says, so the caller checks its
    /// other lines on this one read.
    async fn status_with(&self, line: &str) -> TestResult<String> {
        let deadline = Instant::now() + Duration::from_mins(1);
        loop {
            let status = self.status();
            if status.contains(line) {
                return Ok(status);
            }
            if Instant::now() > deadline {
                return Err(format!("the status never said: {line}").into());
            }
            tokio::time::sleep(TICK).await;
        }
    }

    fn key_file_path(&self) -> std::path::PathBuf {
        self.state.path().join("resident-keys.v1")
    }

    fn key_file(&self) -> TestResult<ResidentKeyFileV1> {
        Ok(ResidentKeyFileV1::open(
            &fs::read(self.key_file_path())?,
            &KEY,
            ResidentHolderV1::Gateway,
        )?)
    }

    /// Write the key file as it is, with the key that `earlier` holds back in
    /// it and named by no log entry.
    fn unname(&self, earlier: &ResidentKeyFileV1, key_id: [u8; 16]) -> TestResult {
        let mut file = self.key_file()?;
        let entry = earlier
            .shared
            .keys
            .iter()
            .find(|entry| entry.key.id() == key_id)
            .ok_or("the earlier file lacks the key")?;
        file.shared.keys.push(entry.clone());
        file.host.handed_out.push(key_id);
        for logged in &mut file.shared.log {
            if let ResidentDeletionV1::Erasure { key_ids, .. } = &mut logged.deletion {
                key_ids.retain(|other| *other != key_id);
            }
        }
        fs::write(self.key_file_path(), file.seal(&KEY)?)?;
        Ok(())
    }

    fn holds(&self, key_id: [u8; 16]) -> TestResult<bool> {
        let file = self.key_file()?;
        Ok(file
            .shared
            .keys
            .iter()
            .any(|entry| entry.key.id() == key_id))
    }

    /// Append `deletion` to the key file's log, under the file's number.
    fn log(&self, deletion: ResidentDeletionV1) -> TestResult {
        let mut file = self.key_file()?;
        file.shared.log.push(ResidentLogEntryV1 {
            number: file.shared.number,
            time: WallTime::now(),
            deletion,
        });
        fs::write(self.key_file_path(), file.seal(&KEY)?)?;
        Ok(())
    }

    /// Every row the database holds for the resident keys.
    fn resident_rows(&self) -> TestResult<Vec<String>> {
        let database = rusqlite::Connection::open(&self.world.fixture.path)?;
        let mut statement = database.prepare("SELECT * FROM resident_records ORDER BY 1, 2")?;
        let columns = statement.column_count();
        let rows = statement.query_map([], |row| {
            (0..columns)
                .map(|column| row.get_ref(column).map(|value| format!("{value:?}")))
                .collect::<Result<Vec<_>, _>>()
                .map(|values| values.join(","))
        })?;
        let read = rows.collect::<Result<Vec<_>, _>>()?;
        Ok(read)
    }

    /// A new unit directory with the erasure credentials, the file key and
    /// `extra`.
    fn credentials(&self, extra: &[(&str, &[u8])]) -> TestResult<std::path::PathBuf> {
        static SERVES: AtomicU64 = AtomicU64::new(0);
        let name = format!("credentials-{}", SERVES.fetch_add(1, Ordering::Relaxed));
        let mut credentials = vec![(CREDENTIAL, KEY.as_slice())];
        credentials.extend_from_slice(extra);
        self.world.credentials(&name, &SIGNER_SEED, &credentials)
    }

    /// Serve this host as `serve --require-local-erasure` does.
    fn serve(&self) -> TestResult<Serving> {
        self.serve_with(ResidentPlaceRunnerV1::default())
    }

    /// [`Self::serve`], with the jobs on the second place run by `place`.
    fn serve_with(&self, place: ResidentPlaceRunnerV1) -> TestResult<Serving> {
        let (gateway, started, _) = self.composed(place)?;
        let driver = LocalErasureDriverTaskV1::spawn_every(&gateway, started, TICK);
        Ok(Serving {
            app: router(state_of(&gateway)),
            gateway,
            driver,
        })
    }

    /// The Gateway of one serve start, its erasure start and its mode, with
    /// nothing running yet.
    fn composed(
        &self,
        place: ResidentPlaceRunnerV1,
    ) -> TestResult<(Gateway, LocalErasureStartV1, GatewayModeBindingV1)> {
        self.composed_with(place, |host, binding| {
            let refused = crate::PositiveRegistrationV1::Refused;
            Ok(local_gateway(host, None, binding, refused)?)
        })
    }

    /// [`Self::composed`], with the Gateway `compose` puts over the host.
    fn composed_with(
        &self,
        place: ResidentPlaceRunnerV1,
        compose: impl FnOnce(ErasureExecutionHostV1, &GatewayModeBindingV1) -> TestResult<Gateway>,
    ) -> TestResult<(Gateway, LocalErasureStartV1, GatewayModeBindingV1)> {
        let credentials = self.credentials(&[])?;
        let mut erasure = LocalErasureServeV1::for_serve(Some(self.world.inputs(&credentials)))?
            .naming_second_place(Some(self.place.path()));
        if let Some(source) = erasure.resident.as_mut() {
            source.paths = self.paths();
            source.place = place;
        }
        let binding = test_binding(GatewayModeProfileIdV1::Local, []);
        let mut host = self.world.host(erasure.composition())?;
        let started = erasure.hold_resident_keys(&mut host)?.start(&mut host);
        let mut gateway = compose(host, &binding)?;
        gateway.store.lift_deadlines_for_test();
        Ok((gateway, started, binding))
    }

    /// A bound host and the source of its resident keys, for a start check
    /// alone.
    fn bound_source(&self) -> TestResult<(ErasureExecutionHostV1, ResidentSourceV1)> {
        let credentials = self.credentials(&[])?;
        let mut composed = LocalErasureServeV1::for_serve(Some(self.world.inputs(&credentials)))?;
        let mut source = composed.resident.take().ok_or("no resident keys")?;
        source.paths = self.paths();
        Ok((self.world.host(composed.composition())?, source))
    }

    /// Run the SQL `statements` on the database.
    fn sql(&self, statements: &str) -> TestResult {
        rusqlite::Connection::open(&self.world.fixture.path)?.execute_batch(statements)?;
        Ok(())
    }

    /// Copy the database, as a backup of it does.
    fn back_up_database(&self) -> TestResult<TempDir> {
        let directory = private(None)?;
        rusqlite::Connection::open(&self.world.fixture.path)?.execute(
            "VACUUM INTO ?1",
            rusqlite::params![text(&directory.path().join("gateway.db"))?],
        )?;
        Ok(directory)
    }

    /// Put `backup` back in the database's place.
    fn put_back(&self, backup: &TempDir) -> TestResult {
        let database = &self.world.fixture.path;
        for suffix in ["-wal", "-shm", ""] {
            fs::remove_file(format!("{database}{suffix}")).ok();
        }
        fs::copy(backup.path().join("gateway.db"), database)?;
        Ok(())
    }

    /// The Fork-admission credentials beside this host's, and the path of
    /// the socket.
    fn fork_credentials(&self) -> TestResult<(PathBuf, PathBuf)> {
        let managed = managed_credentials_for_test()?;
        let fork = managed
            .iter()
            .map(|(name, bytes)| (*name, bytes.as_slice()))
            .collect::<Vec<_>>();
        let credentials = self.credentials(&fork)?;
        let runtime = self.other.path().join("run");
        fs::create_dir_all(&runtime)?;
        fs::set_permissions(&runtime, Permissions::from_mode(0o750))?;
        Ok((credentials, runtime.join("fork-admission.sock")))
    }

    /// An older database put back, without an erasure that the log has for
    /// `person`, whom the Local Principal record doesn't name.
    async fn put_back_nobody_can_ask(&self, person: EntityId) -> TestResult {
        let backup = self.back_up_database()?;
        let stopped = {
            let serving = self.serve()?;
            let receipt = serving.erase("private-subject-data").await?;
            serving.receipted(&receipt).await?;
            serving.stop().await
        };
        stopped?;
        // The erasure destroyed no key. A start logs it, if serving didn't.
        let logged = {
            let serving = self.serve()?;
            serving.stop().await
        };
        logged?;
        self.put_back(&backup)?;
        let mut file = self.key_file()?;
        for logged in &mut file.shared.log {
            if let ResidentDeletionV1::Erasure { person: named, .. } = &mut logged.deletion {
                *named = person;
            }
        }
        fs::write(self.key_file_path(), file.seal(&KEY)?)?;
        Ok(())
    }

    /// An active person key, an older database without the erasure that
    /// then destroys it, and that database put back.
    async fn put_back_before_an_erasure(&self) -> TestResult<([u8; 16], Value)> {
        // `actor()?` stands apart from the awaits, so no error of it is held
        // across one (`future_not_send`).
        let person = actor()?;
        let key_id = {
            let serving = self.serve()?;
            let key_id = serving.person_key(person).await?;
            serving.stop().await.map(|()| key_id)
        };
        let key_id = key_id?;
        let backup = self.back_up_database()?;
        let receipt = {
            let serving = self.serve()?;
            let receipt = serving.erase("private-subject-data").await?;
            serving.receipted(&receipt).await?;
            serving.stop().await.map(|()| receipt)
        };
        let receipt = receipt?;
        self.put_back(&backup)?;
        Ok((key_id, receipt))
    }
}

fn state_of(gateway: &Gateway) -> AppState {
    AppState {
        gateway: gateway.clone(),
        ledger_view: LedgerView::default(),
        ledger_write: LedgerWriteMode::Disabled,
    }
}

/// One request of the fixture actor, with its status and JSON body.
async fn call(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> TestResult<(StatusCode, Value)> {
    call_under(app, method, uri, body, "erasure-1").await
}

/// [`call`], with `key` as the `Idempotency-Key` of a body.
async fn call_under(
    app: &Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
    key: &str,
) -> TestResult<(StatusCode, Value)> {
    let mut request = Request::builder()
        .header("host", "localhost")
        .method(method)
        .uri(uri)
        .header(ACTOR_ENTITY_HEADER, actor()?.to_string());
    let body = match body {
        Some(body) => {
            request = request
                .header("content-type", "application/json")
                .header("idempotency-key", key);
            Body::from(serde_json::to_vec(&body)?)
        }
        None => Body::empty(),
    };
    let request = request.body(body)?;
    let response = app.clone().oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok((
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    ))
}

/// How many erasures the store notes to be repeated.
fn noted_repeats(rows: &mut dyn ResidentKeyStorePortV1) -> Result<usize, ResidentKeyStoreErrorV1> {
    let query = resident_start_query(
        ResidentHolderV1::Gateway,
        &ResidentFileStateV1::Missing,
        None,
    );
    rows.resident_start_facts(&query)
        .map(|facts| facts.repeats.len())
}

fn erasure_body(scope: &str) -> Value {
    json!({"scope": scope, "impact_acknowledged": true})
}

/// A served Gateway with resident keys.
///
/// A test serves it in a block of its own, ends the block with `stop` and names
/// the result before its `?`, so that no lock, permit or temporary of the
/// Gateway outlives the served phase.
struct Serving {
    gateway: Gateway,
    driver: LocalErasureDriverTaskV1,
    app: Router,
}

fn keys_of(gateway: &Gateway) -> TestResult<&Arc<ResidentKeysV1>> {
    gateway
        .local_erasure_wake
        .get()
        .and_then(LocalErasureTriggerV1::resident_keys)
        .ok_or_else(|| "the Gateway holds no resident keys".into())
}

impl Serving {
    fn keys(&self) -> TestResult<&Arc<ResidentKeysV1>> {
        keys_of(&self.gateway)
    }

    /// The person's key, once one can be given.
    async fn person_key(&self, person: EntityId) -> TestResult<[u8; 16]> {
        let deadline = Instant::now() + Duration::from_mins(1);
        loop {
            let asked = self.gateway.resident_person_key(person).await;
            match asked {
                Ok(key_id) => return Ok(key_id),
                Err(error) if Instant::now() > deadline => return Err(error.into()),
                Err(_) => {}
            }
            tokio::time::sleep(TICK).await;
        }
    }

    /// Request the fixture actor's erasure of `scope`, and return its
    /// receipt.
    async fn erase(&self, scope: &str) -> TestResult<Value> {
        let (status, receipt) = call(
            &self.app,
            "POST",
            "/v1/me/erasures",
            Some(erasure_body(scope)),
        )
        .await?;
        assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
        Ok(receipt)
    }

    /// The erasure resource of `receipt`.
    async fn erasure(&self, receipt: &Value) -> TestResult<Value> {
        let id = receipt["request_id"].as_str().ok_or("no request id")?;
        let uri = format!("/v1/me/erasures/{id}");
        Ok(call(&self.app, "GET", &uri, None).await?.1)
    }

    /// Whether the erasure of `receipt` has its first receipt.
    async fn has_receipt(&self, receipt: &Value) -> TestResult<bool> {
        let erasure = self.erasure(receipt).await?;
        Ok(matches!(
            erasure["state"].as_str(),
            Some("complete" | "partial-failure")
        ))
    }

    async fn receipted(&self, receipt: &Value) -> TestResult {
        eventually!("no first receipt", self.has_receipt(receipt).await?);
        Ok(())
    }

    /// The fixture actor's Preference under `key`, created once a key is
    /// ready.
    async fn created_preference(&self, key: &str) -> TestResult<Value> {
        let mut answer;
        eventually!("no key was ready", {
            answer = self.create_preference_under(key).await?;
            answer.0 != StatusCode::SERVICE_UNAVAILABLE
        });
        let (status, created) = answer;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        Ok(created)
    }

    /// Create the fixture actor's Preference.
    async fn create_preference(&self) -> TestResult<(StatusCode, Value)> {
        self.create_preference_under("erasure-1").await
    }

    /// [`Self::create_preference`] under the `Idempotency-Key` `key`.
    async fn create_preference_under(&self, key: &str) -> TestResult<(StatusCode, Value)> {
        let body = json!({
            "schema_version": 1,
            "weights": [{"dimension": "quokka", "weight_micro": 5}],
        });
        call_under(&self.app, "POST", "/v1/preferences", Some(body), key).await
    }

    /// Create the fixture actor's `OptionSpec`, once their key is assigned.
    async fn created_option_spec(&self) -> TestResult<Value> {
        let body = Some(option_spec("Numbat Den"));
        let uri = "/v1/option-specs";
        let (status, created) = call_under(&self.app, "POST", uri, body, "options").await?;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        Ok(created)
    }

    async fn status_of(&self, uri: &str) -> TestResult<StatusCode> {
        Ok(call(&self.app, "GET", uri, None).await?.0)
    }

    async fn row_state(&self, key_id: [u8; 16]) -> Option<ResidentKeyStateV1> {
        in_executor(&self.gateway.store, move |rows| rows.resident_key(key_id))
            .await
            .flatten()
            .map(|row| row.state)
    }

    /// The number of the key file that the database has noted.
    async fn noted_number(&self) -> Option<u64> {
        in_executor(&self.gateway.store, |rows| {
            rows.resident_key_files(ResidentHolderV1::Gateway)
        })
        .await
        .and_then(|files| files.first().and_then(|file| file.number))
        .map(NonZeroU64::get)
    }

    async fn stop(self) -> TestResult {
        drop(self.app);
        self.driver.stop().await;
        self.gateway.shutdown().await?;
        Ok(())
    }
}

/// The key service of a served host lends the key of an active row. Two writes
/// of the same row, such as one after a rolled back attempt, never share a
/// salt.
#[tokio::test]
async fn each_write_under_a_lent_person_key_has_its_own_salt() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let person = actor()?;
        let key_id = serving.person_key(person).await?;
        let row = in_executor(&serving.gateway.store, move |rows| {
            rows.resident_key(key_id)
        })
        .await
        .flatten()
        .ok_or("no key row")?;
        assert_salted_writes(serving.keys()?.as_ref(), person, &row)?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

fn assert_salted_writes(
    service: &dyn PersonSealPortV1,
    person: EntityId,
    row: &ResidentKeyRowV1,
) -> TestResult {
    let key = service.person_key(person, None, Some(row))?;
    assert_eq!((key.key_id, key.person), (row.key_id, person));
    assert_eq!(
        service.person_key(person, Some(key.epoch), None),
        Err(PersonSealErrorV1::KeyNotActive)
    );
    let unknown = PersonKeyRefV1 {
        key_id: [0x5a; 16],
        ..key
    };
    assert_eq!(
        service.lend(&unknown).err(),
        Some(PersonSealErrorV1::Unavailable)
    );

    let session: Rc<dyn PersonSealSessionV1> = Rc::from(service.lend(&key)?);
    let timeline = TimelineId::new();
    let tick = PersonTickRefV1 {
        timeline,
        generation: 1,
        tick: 3,
    };
    let row_key = [PersonKeyColumnV1::Integer(3)];
    let node = PersonTickRowRefV1 {
        table: PersonTickTableV1::Nodes,
        row_key: &row_key,
        position: 0,
    };
    let mut rolled_back = session.seal_tick(&tick)?;
    rolled_back.seal(&node, b"first")?;
    let mut written = session.seal_tick(&tick)?;
    let sealed = written.seal(&node, b"second")?;
    assert_ne!(written.salt(), rolled_back.salt());
    let reader = Rc::clone(&session).open_tick(&tick, &written.salt())?;
    assert_eq!(reader.open(&node, &sealed)?.as_slice(), b"second");

    let record = PersonRecordRefV1 {
        timeline,
        table: "counterfactual_forks",
        row_key: &row_key,
    };
    let first = session.seal_record(&record, b"digests")?;
    let updated = session.seal_record(&record, b"digests")?;
    assert_ne!(updated, first);
    assert_eq!(
        session.open_record(&record, &updated)?.as_slice(),
        b"digests"
    );
    Ok(())
}

/// A served host keeps ready keys, writes and confirms its copy, gives each
/// person one key, and destroys it in an erasure. The next key of the person
/// is another.
#[tokio::test]
async fn a_served_host_assigns_copies_and_destroys_person_keys() -> TestResult {
    let host = Host::new()?;
    host.back_up()?;
    let copy = host.place.path().join("resident-keys.v1.copy");
    let stopped = {
        let serving = host.serve()?;

        let key_id = serving.person_key(actor()?).await?;
        assert_eq!(serving.person_key(actor()?).await?, key_id);
        assert_ne!(serving.person_key(other_actor()?).await?, key_id);
        assert!(host.holds(key_id)?);
        assert_eq!(
            serving.row_state(key_id).await,
            Some(ResidentKeyStateV1::Active)
        );
        eventually!("no copy was written", copy.exists());
        eventually!(
            "no confirmed number was noted",
            serving.noted_number().await.is_some()
        );
        let status = host.status_with("Confirmed copy: number").await?;
        assert!(status.contains("Keys that an erasure can't delete: none"));
        assert!(status.contains("New erasure requests: accepted"));

        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        assert!(!host.holds(key_id)?);
        assert_eq!(
            serving.row_state(key_id).await,
            Some(ResidentKeyStateV1::Destroyed)
        );
        // Final once a confirmed copy holds the log entry.
        eventually!(
            "the deletion never became final",
            serving.erasure(&receipt).await?["deletion_final"] == true
        );
        assert_ne!(serving.person_key(actor()?).await?, key_id);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// An erasure that takes no key out of the key file has its log entry without
/// a restart, and so becomes final.
#[tokio::test]
async fn an_erasure_without_a_key_is_final_without_a_restart() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let receipt = serving.erase("consented-shared-data").await?;
        serving.receipted(&receipt).await?;
        eventually!(
            "the deletion never became final",
            serving.erasure(&receipt).await?["deletion_final"] == true
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A frozen erasure that the log doesn't tell of.
fn unlogged(
    number: u8,
    person: EntityId,
    class: ResidentErasureClassV1,
) -> TestResult<ResidentStoredErasureV1> {
    let erasure_id = Ulid::from_bytes([number; 16]);
    // The key file takes an entry only under the request of its erasure.
    Ok(ResidentStoredErasureV1 {
        identity: ResidentErasureIdentityV1 {
            request: local_erasure_request_v1(erasure_id)?,
            erasure_id,
            person,
            class,
        },
        time: None,
        receipt: false,
        logged: false,
    })
}

/// What a store with these keys and erasures would say.
fn facts_of(
    keys: Vec<ResidentKeyRowV1>,
    erasures: Vec<ResidentStoredErasureV1>,
) -> ResidentStartFactsV1 {
    ResidentStartFactsV1 {
        keys,
        person_records: Vec::new(),
        files: Vec::new(),
        erasures,
        ended_grants: Vec::new(),
        retentions: Vec::new(),
        log_grants: Vec::new(),
        withdrawn: Vec::new(),
        repeats: Vec::new(),
        highest_time: WallTime::from_micros(0),
        principal_actors: Vec::new(),
    }
}

/// The erasures that the key file's log tells of, one per entry, in order.
fn logged_erasures(host: &Host) -> TestResult<Vec<u8>> {
    Ok(host
        .key_file()?
        .shared
        .log
        .iter()
        .filter_map(|entry| match entry.deletion {
            ResidentDeletionV1::Erasure { erasure_id, .. } => Some(erasure_id.to_bytes()[0]),
            _ => None,
        })
        .collect())
}

/// An erasure has an entry of its own only where no key step will write one,
/// and only once.
#[tokio::test]
async fn only_an_erasure_that_takes_no_key_is_logged_without_one() -> TestResult {
    use ResidentErasureClassV1::{ConsentedSharedData, PrivateSubjectData};

    let host = Host::new()?;
    let key_id = {
        let serving = host.serve()?;
        let key_id = serving.person_key(actor()?).await?;
        serving.stop().await.map(|()| key_id)
    };
    let key_id = key_id?;
    let (mut bound, source) = host.bound_source()?;
    let keys = source.hold(&mut bound)?.ok_or("no resident keys")?;
    let row = in_host_store(&mut bound, |store| store.resident_key(key_id))?.ok_or("no row")?;
    let destroyed = ResidentKeyRowV1 {
        state: ResidentKeyStateV1::Destroyed,
        ..row
    };
    let (person, other) = (actor()?, other_actor()?);

    // The key step of this one takes the person's key and logs it.
    let frozen_at = |number, person, class, micros| {
        unlogged(number, person, class).map(|erasure| ResidentStoredErasureV1 {
            time: Some(WallTime::from_micros(micros)),
            ..erasure
        })
    };
    let read = row.highest_time_read.as_micros();
    let taking = facts_of(
        vec![row],
        vec![frozen_at(1, person, PrivateSubjectData, read + 1)?],
    );
    keys.log_keyless(&taking);
    assert_eq!(logged_erasures(&host)?, Vec::<u8>::new());

    // These take no key: another class, another person, a key that is gone.
    let told = ResidentStoredErasureV1 {
        logged: true,
        ..unlogged(5, person, ConsentedSharedData)?
    };
    let without = facts_of(
        vec![row],
        vec![
            frozen_at(2, person, ConsentedSharedData, read + 1)?,
            frozen_at(3, other, PrivateSubjectData, read + 1)?,
            told,
        ],
    );
    keys.log_keyless(&without);
    let gone = facts_of(
        vec![destroyed],
        vec![frozen_at(4, person, PrivateSubjectData, read + 1)?],
    );
    keys.log_keyless(&gone);
    // A key assigned after an erasure froze is not one that it takes.
    let later = facts_of(
        vec![row],
        vec![frozen_at(6, person, PrivateSubjectData, read)?],
    );
    keys.log_keyless(&later);
    assert_eq!(logged_erasures(&host)?, [2, 3, 4, 6]);

    // What the log tells of already is not written again.
    let status = host.paths().status_file;
    fs::write(&status, "kept")?;
    keys.log_keyless(&without);
    assert!(status.exists());
    assert_eq!(logged_erasures(&host)?, [2, 3, 4, 6]);
    Ok(())
}

/// The driver has the key file looked after once it has frozen a request, and
/// doesn't leave that to the next tick.
#[tokio::test]
async fn a_frozen_erasure_is_logged_without_waiting_for_a_tick() -> TestResult {
    let host = Host::new()?;
    let (gateway, started, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    // The start wrote a status already. The next one is written at the end of
    // the first look at the key file.
    fs::remove_file(host.paths().status_file)?;
    let hour = Duration::from_hours(1);
    let serving = Serving {
        app: router(state_of(&gateway)),
        driver: LocalErasureDriverTaskV1::spawn_every(&gateway, started, hour),
        gateway,
    };
    let stopped = {
        host.status_with("New erasure requests: accepted").await?;
        serving.erase("consented-shared-data").await?;
        eventually!("no entry was written", !logged_erasures(&host)?.is_empty());
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A log without room for an erasure without a key is tried again only after
/// another write of the key file.
#[tokio::test]
async fn a_full_log_is_not_asked_again_before_the_next_write() -> TestResult {
    let host = Host::new()?;
    host.serve()?.stop().await?;
    host.log(ResidentDeletionV1::RetentionEnded {
        room: actor()?,
        key_ids: (1..=3_500_000_u32)
            .map(|index| u128::from(index).to_be_bytes())
            .collect(),
    })?;
    let (mut bound, source) = host.bound_source()?;
    let keys = source.hold(&mut bound)?.ok_or("no resident keys")?;
    let facts = facts_of(
        Vec::new(),
        vec![unlogged(
            2,
            actor()?,
            ResidentErasureClassV1::ConsentedSharedData,
        )?],
    );

    keys.log_keyless(&facts);
    assert_eq!(logged_erasures(&host)?, Vec::<u8>::new());
    let status = host.paths().status_file;
    fs::write(&status, "kept")?;
    keys.log_keyless(&facts);
    assert!(status.exists());

    // As after another write of the key file: it is tried again, which
    // removes the status first.
    let mut running = keys.lock();
    running.log_full_at = Some(running.holder.writes() + 1);
    drop(running);
    keys.log_keyless(&facts);
    assert!(!status.exists());
    Ok(())
}

/// A held subject's key is not handed out again either.
#[tokio::test]
async fn a_held_subject_is_handed_no_key_that_they_have() -> TestResult {
    let host = Host::new()?;
    let (
        Serving {
            gateway,
            driver,
            app,
        },
        key_id,
    ) = {
        let serving = host.serve()?;
        let key_id = serving.person_key(actor()?).await?;
        (serving, key_id)
    };
    driver.stop().await;
    // Nothing drives the request now, so the key stays.
    let stopped = {
        let serving = Serving {
            driver: LocalErasureDriverTaskV1::spawn(&gateway, LocalErasureStartV1::default()),
            gateway,
            app,
        };
        serving.erase("private-subject-data").await?;
        assert_eq!(
            serving.gateway.resident_person_key(actor()?).await,
            Err(ResidentPersonKeyErrorV1::Unavailable)
        );
        assert_eq!(
            serving.row_state(key_id).await,
            Some(ResidentKeyStateV1::Active)
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A runner that loses every job, so no copy is written or confirmed.
fn lose_every_job() -> ResidentPlaceRunnerV1 {
    fn lose(job: PlaceJobV1) {
        drop(job);
    }
    ResidentPlaceRunnerV1 {
        run: lose,
        start_limit: Duration::from_mins(1),
    }
}

/// The store notes an erasure as logged from any held entry of it. While
/// another entry of that erasure, as the one that names the key, still waits
/// for a copy, the deletion isn't final.
#[tokio::test]
async fn an_entry_that_waits_for_a_copy_keeps_a_logged_erasure_not_final() -> TestResult {
    let host = Host::new()?;
    host.back_up()?;
    let stopped = {
        let serving = host.serve()?;
        serving.person_key(actor()?).await?;
        serving.stop().await
    };
    stopped?;
    let receipt = {
        let serving = host.serve_with(lose_every_job())?;
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        assert_eq!(serving.erasure(&receipt).await?["deletion_final"], false);
        serving.stop().await.map(|()| receipt)
    };
    let receipt = receipt?;

    // A start before the key step had logged the erasure without a key, and a
    // copy holds that entry.
    let mut file = host.key_file()?;
    let mut keyless = file.shared.log.first().ok_or("no log entry")?.clone();
    keyless.number = keyless.number.checked_sub(1).ok_or("no earlier number")?;
    let ResidentDeletionV1::Erasure {
        key_ids,
        request_digest,
        ..
    } = &mut keyless.deletion
    else {
        return Err("not an erasure".into());
    };
    key_ids.clear();
    let request = *request_digest;
    file.host.first_held.insert(
        0,
        ResidentFirstHeldV1 {
            number: keyless.number,
            time: WallTime::now(),
        },
    );
    file.shared.log.insert(0, keyless);
    fs::write(host.key_file_path(), file.seal(&KEY)?)?;

    let stopped = {
        let serving = host.serve_with(lose_every_job())?;
        let stored = in_executor(&serving.gateway.store, move |rows| {
            rows.resident_stored_erasure(request)
        })
        .await
        .flatten()
        .ok_or("no stored erasure")?;
        assert!(stored.receipt && stored.logged);
        assert_eq!(serving.erasure(&receipt).await?["deletion_final"], false);
        serving.stop().await
    };
    stopped?;

    let stopped = {
        let serving = host.serve()?;
        eventually!(
            "the deletion never became final",
            serving.erasure(&receipt).await?["deletion_final"] == true
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// Starting again writes the log anew, so a deletion that was final waits for
/// the new file's first confirmed copy.
#[tokio::test]
async fn a_final_deletion_waits_again_after_starting_again() -> TestResult {
    let host = Host::new()?;
    host.back_up()?;
    let receipt = {
        let serving = host.serve()?;
        serving.person_key(actor()?).await?;
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        eventually!(
            "the deletion never became final",
            serving.erasure(&receipt).await?["deletion_final"] == true
        );
        serving.stop().await.map(|()| receipt)
    };
    let receipt = receipt?;
    host.command(&["start-again", &host.world.fixture.path])?;
    // The old key file's copy isn't overwritten, so it is removed.
    fs::remove_file(host.place.path().join("resident-keys.v1.copy"))?;

    let stopped = {
        let serving = host.serve_with(lose_every_job())?;
        assert_eq!(serving.erasure(&receipt).await?["deletion_final"], false);
        serving.stop().await
    };
    stopped?;

    let stopped = {
        let serving = host.serve()?;
        eventually!(
            "the deletion never became final again",
            serving.erasure(&receipt).await?["deletion_final"] == true
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A restore keeps the deletions of its copy final. A later one isn't final
/// until a copy of the restored file holds it.
#[tokio::test]
async fn a_restored_copy_keeps_its_deletions_final() -> TestResult {
    let host = Host::new()?;
    let private_key = host.back_up()?;
    let receipt = {
        let serving = host.serve()?;
        serving.person_key(actor()?).await?;
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        eventually!(
            "the deletion never became final",
            serving.erasure(&receipt).await?["deletion_final"] == true
        );
        eventually!("the copy stayed behind the key file", host.copied()?);
        serving.stop().await.map(|()| receipt)
    };
    let receipt = receipt?;
    host.restore(private_key)?;

    let later = {
        let serving = host.serve_with(lose_every_job())?;
        assert_eq!(serving.erasure(&receipt).await?["deletion_final"], true);
        let body = Some(erasure_body("consented-shared-data"));
        let (status, later) =
            call_under(&serving.app, "POST", "/v1/me/erasures", body, "erasure-2").await?;
        assert_eq!(status, StatusCode::ACCEPTED, "{later}");
        serving.receipted(&later).await?;
        assert_eq!(serving.erasure(&later).await?["deletion_final"], false);
        serving.stop().await.map(|()| later)
    };
    let later = later?;

    // It is logged by now, and no copy holds that entry yet.
    let stopped = {
        let serving = host.serve_with(lose_every_job())?;
        assert_eq!(serving.erasure(&later).await?["deletion_final"], false);
        assert_eq!(serving.erasure(&receipt).await?["deletion_final"], true);
        serving.stop().await
    };
    stopped?;

    let stopped = {
        let serving = host.serve()?;
        eventually!(
            "the later deletion never became final",
            serving.erasure(&later).await?["deletion_final"] == true
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// Starting again over an older database leaves the row and record of a key
/// that the log names to the next start. Its revisions read as deleted at
/// once, the next start destroys the key under the log entry's digest, and the
/// repeated erasure ends as the first one did.
#[tokio::test]
async fn starting_again_leaves_a_logged_key_to_the_next_start() -> TestResult {
    let host = Host::new()?;
    let person = actor()?;
    let phase = {
        let serving = host.serve()?;
        let uri = preference_uri(&serving.created_preference("first").await?)?;
        let key_id = serving.person_key(person).await?;
        serving.stop().await.map(|()| (uri, key_id))
    };
    let (uri, key_id) = phase?;
    let backup = host.back_up_database()?;
    let phase = {
        let serving = host.serve()?;
        let first = serving.erase("private-subject-data").await?;
        serving.receipted(&first).await?;
        let ended = serving.erasure(&first).await?["state"].clone();
        serving.stop().await.map(|()| (first, ended))
    };
    let (first, ended) = phase?;
    host.put_back(&backup)?;

    let start_again = ["start-again", &host.world.fixture.path];
    for erased in [1, 0] {
        let report = host.report(&start_again)?;
        let said = format!(
            "\nRecorded in the database as gone: 0 keys and 0 person keys.\nPreference and option revisions that no key opens, erased now: {erased}.\n"
        );
        assert!(report.contains(&said), "{report}");
        let row = host.row(key_id)?.ok_or("no row")?;
        assert_eq!(row.state, ResidentKeyStateV1::Active);
    }
    let file = host.key_file()?;
    let digest = file
        .shared
        .log
        .iter()
        .find(|entry| matches!(entry.deletion, ResidentDeletionV1::Erasure { .. }))
        .and_then(resident_log_entry_authorization)
        .ok_or("the log has no erasure")?;

    let stopped = {
        let serving = host.serve()?;
        assert_eq!(
            serving.row_state(key_id).await,
            Some(ResidentKeyStateV1::Destroyed)
        );
        let again = serving.erase("private-subject-data").await?;
        assert_eq!(again["request_id"], first["request_id"]);
        serving.receipted(&again).await?;
        assert_eq!(serving.erasure(&again).await?["state"], ended);
        eventually!(
            "the routes stayed closed",
            serving.status_of(&uri).await? == StatusCode::GONE
        );
        serving.stop().await
    };
    stopped?;
    let row = host.row(key_id)?.ok_or("no row")?;
    assert_eq!(
        row.reason,
        Some(ResidentDestructionReasonV1::LogEntry(digest))
    );
    Ok(())
}

/// While the key file can't be written, an erasure's key step is refused: the
/// request stays open without a receipt, the person gets no new key and no
/// second erasure, and the status says why. Once the file can be written
/// again, the step succeeds without a new request.
#[tokio::test]
async fn a_refused_key_deletion_stays_pending_until_the_file_is_written() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let key_id = serving.person_key(actor()?).await?;
        let other_key = serving.person_key(other_actor()?).await?;
        let person = actor()?;

        fs::set_permissions(host.state.path(), Permissions::from_mode(0o500))?;
        let receipt = serving.erase("private-subject-data").await?;
        let status = host
            .status_with("Keys that an erasure can't delete: 1, since")
            .await?;
        assert!(status.contains("because the key file can't be written"));
        assert!(!serving.has_receipt(&receipt).await?);
        assert_eq!(serving.erasure(&receipt).await?["deletion_final"], false);
        assert!(host.holds(key_id)?);
        assert_eq!(
            serving.row_state(key_id).await,
            Some(ResidentKeyStateV1::DestructionPending)
        );
        assert_eq!(
            serving.gateway.resident_person_key(person).await,
            Err(ResidentPersonKeyErrorV1::Unavailable)
        );

        fs::set_permissions(host.state.path(), Permissions::from_mode(0o700))?;
        serving.receipted(&receipt).await?;
        assert!(!host.holds(key_id)?);
        host.status_with("Keys that an erasure can't delete: none")
            .await?;
        // The log names the key now, so it can be removed once more.
        let removal = ResidentPersonKeyRemovalV1 {
            key_id,
            person,
            erasure: None,
        };
        assert_eq!(serving.keys()?.remove_person_key(&removal), Ok(()));
        // Neither the file nor the log has this one.
        let unknown = ResidentPersonKeyRemovalV1 {
            key_id: [0x5a; 16],
            ..removal
        };
        assert_eq!(serving.keys()?.remove_person_key(&unknown), Ok(()));
        // A key that the file holds and the log doesn't name can't be removed
        // without its erasure. The status counts it, as every key that stays.
        let unlogged = ResidentPersonKeyRemovalV1 {
            key_id: other_key,
            person: other_actor()?,
            erasure: None,
        };
        assert_eq!(
            serving.keys()?.remove_person_key(&unlogged),
            Err(ResidentKeyRemovalErrorV1::Unavailable)
        );
        assert!(host
            .status()
            .contains("Keys that an erasure can't delete: 1, since"));
        assert!(host.holds(other_key)?);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// After an older database is put back, every route but health and the
/// erasure routes answers `503 erasure-repeat-required` until the erasure has
/// been requested again and run.
#[tokio::test]
async fn an_older_database_closes_the_routes_until_the_erasure_is_repeated() -> TestResult {
    let host = Host::new()?;
    let (key_id, first) = host.put_back_before_an_erasure().await?;

    let stopped = {
        let serving = host.serve()?;
        // Closed from the first request, before any upkeep has run.
        assert_eq!(
            serving.status_of("/v1/ledger").await?,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            serving.row_state(key_id).await,
            Some(ResidentKeyStateV1::Destroyed)
        );
        assert!(host.status().contains("Erasures still to be repeated: 1"));
        assert!(host
            .status()
            .contains("Of those, nobody here can ask for: 0"));
        let (status, problem) = call(&serving.app, "GET", "/v1/session", None).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let example: Value = serde_json::from_str(include_str!(
            "../../../../contracts/gateway/v1/examples/erasure-repeat-required.json"
        ))?;
        assert_eq!(problem, example["response"]["body"]);
        for uri in ["/v1/ledger", "/nowhere"] {
            assert_eq!(
                serving.status_of(uri).await?,
                StatusCode::SERVICE_UNAVAILABLE,
                "{uri}"
            );
        }
        assert_eq!(serving.status_of("/health").await?, StatusCode::OK);
        // The metrics count each refusal of the gate by its own reason.
        let text = series(&serving.gateway.telemetry);
        let counted = "piglor_unavailable_total{reason=\"erasure-repeat\"} 4\n";
        assert!(text.contains(counted), "{text}");
        let spectator = spectator_router(state_of(&serving.gateway));
        let (status, _) = call(&spectator, "GET", "/v1/ledger", None).await?;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        drop(spectator);

        // The logged erasure had another class.
        let (status, problem) = call(
            &serving.app,
            "POST",
            "/v1/me/erasures",
            Some(erasure_body("consented-shared-data")),
        )
        .await?;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(problem["code"], "idempotency-conflict");

        let again = serving.erase("private-subject-data").await?;
        assert_eq!(again["request_id"], first["request_id"]);
        serving.receipted(&again).await?;
        eventually!(
            "the routes stayed closed",
            serving.status_of("/v1/ledger").await? == StatusCode::OK
        );
        // The routes open before the upkeep has written the status of that pass.
        host.status_with("Erasures still to be repeated: 0").await?;
        assert_ne!(serving.person_key(actor()?).await?, key_id);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// An erasure of a person whom the Local Principal record doesn't name can't
/// be asked for here. The status shows it, and the routes stay open.
#[tokio::test]
async fn a_repeat_that_nobody_here_can_ask_for_keeps_the_routes_open() -> TestResult {
    let host = Host::new()?;
    host.put_back_nobody_can_ask(EntityId::from_ulid(Ulid::from_bytes([0x5e; 16])))
        .await?;

    let status_file = host.paths().status_file;
    let stopped = {
        let serving = host.serve()?;
        assert_eq!(serving.status_of("/v1/ledger").await?, StatusCode::OK);
        assert!(host.status().contains("Erasures still to be repeated: 1"));
        assert!(host
            .status()
            .contains("Of those, nobody here can ask for: 1"));
        // Upkeep, which writes the status after it has looked at the notes,
        // leaves the routes open too.
        fs::remove_file(&status_file)?;
        eventually!("the upkeep didn't run", status_file.exists());
        assert_eq!(serving.status_of("/v1/ledger").await?, StatusCode::OK);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// The log names the erasure but not the person's key, as when the key's
/// entry didn't fit. While the repeated erasure can't delete the key, the
/// routes stay closed and the status says why.
#[tokio::test]
async fn a_refused_key_keeps_the_routes_closed_after_an_older_database() -> TestResult {
    let host = Host::new()?;
    let key_id = {
        let serving = host.serve()?;
        let key_id = serving.person_key(actor()?).await?;
        serving.stop().await.map(|()| key_id)
    };
    let key_id = key_id?;
    let backup = host.back_up_database()?;
    let earlier = host.key_file()?;
    let stopped = {
        let serving = host.serve()?;
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        serving.stop().await
    };
    stopped?;
    host.put_back(&backup)?;
    host.unname(&earlier, key_id)?;

    let stopped = {
        let serving = host.serve()?;
        assert_eq!(
            serving.row_state(key_id).await,
            Some(ResidentKeyStateV1::Active)
        );
        fs::set_permissions(host.state.path(), Permissions::from_mode(0o500))?;
        let again = serving.erase("private-subject-data").await?;
        let status = host
            .status_with("because the key file can't be written")
            .await?;
        assert!(status.contains("Erasures still to be repeated: 1"));
        assert!(!serving.has_receipt(&again).await?);
        assert_eq!(
            serving.status_of("/v1/ledger").await?,
            StatusCode::SERVICE_UNAVAILABLE
        );

        fs::set_permissions(host.state.path(), Permissions::from_mode(0o700))?;
        serving.receipted(&again).await?;
        eventually!(
            "the routes stayed closed",
            serving.status_of("/v1/ledger").await? == StatusCode::OK
        );
        assert!(!host.holds(key_id)?);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// The Fork-admission socket of a closed Gateway answers
/// `authority-unavailable`, and admits again once the erasure has run.
#[tokio::test]
async fn the_fork_socket_is_closed_while_an_erasure_has_to_be_repeated() -> TestResult {
    let host = Host::new()?;
    provision_current_peer_for_test(&host.world.fixture.path)?;
    host.put_back_before_an_erasure().await?;

    let (credentials, socket) = host.fork_credentials()?;
    let (gateway, listener, started) = start_managed_for_test(
        &host.world.fixture.path,
        (
            credentials.as_path(),
            host.world.inputs(&credentials).trust_state,
        ),
        (&socket, Some(host.paths())),
        pos_core::ErasureRecoveryLimitsV1::compiled_maximum(),
    )?;
    let driver = LocalErasureDriverTaskV1::spawn_every(&gateway, started, TICK);
    let stopped = {
        let serving = Serving {
            app: router(state_of(&gateway)),
            gateway,
            driver,
        };
        assert_eq!(request(&socket, &bind_payload(5), false)?, rejected(5));

        let again = serving.erase("private-subject-data").await?;
        serving.receipted(&again).await?;
        eventually!(
            "the socket stayed closed",
            request(&socket, &bind_payload(6), false)?.starts_with(&BIND_OK)
        );
        listener.stop().await?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// An erasure that was asked for holds its subject before any key is touched:
/// the person gets no key, and the key that was taken for them stays ready.
#[tokio::test]
async fn a_held_subject_gets_no_person_key() -> TestResult {
    let host = Host::new()?;
    let Serving {
        gateway,
        driver,
        app,
    } = host.serve()?;
    let keys = keys_of(&gateway)?;
    eventually!("no key was ready", keys.reserve().is_some());
    driver.stop().await;
    // Nothing drives the request now, so it stays open.
    let stopped = {
        let serving = Serving {
            driver: LocalErasureDriverTaskV1::spawn(&gateway, LocalErasureStartV1::default()),
            gateway,
            app,
        };
        let keys = serving.keys()?;
        let ready = keys.reserve().ok_or("no key was ready")?;
        keys.give_back_unless_stored(&serving.gateway.store, ready.0)
            .await;

        serving.erase("private-subject-data").await?;
        assert_eq!(
            serving.gateway.resident_person_key(actor()?).await,
            Err(ResidentPersonKeyErrorV1::Unavailable)
        );
        assert_eq!(keys.reserve(), Some(ready));
        keys.give_back_unless_stored(&serving.gateway.store, ready.0)
            .await;
        // Another subject is free.
        assert_eq!(
            serving.gateway.resident_person_key(other_actor()?).await,
            Ok(ready.0)
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// Two first creates of one person that run at once both get the one key that
/// is assigned, under one idempotency key or two.
#[tokio::test]
async fn concurrent_first_creates_share_the_persons_key() -> TestResult {
    for [first, second] in [["once", "once"], ["first", "second"]] {
        let host = Host::new()?;
        let stopped = {
            let serving = host.serve()?;
            // Another person's key shows that keys are ready.
            serving.person_key(other_actor()?).await?;
            let (one, two) = tokio::join!(
                serving.create_preference_under(first),
                serving.create_preference_under(second)
            );
            let (one, two) = (one?, two?);
            let mut statuses = [one.0, two.0];
            statuses.sort_unstable();
            if first == second {
                assert_eq!(statuses, [StatusCode::OK, StatusCode::CREATED]);
                assert_eq!(one.1, two.1);
            } else {
                assert_eq!(statuses, [StatusCode::CREATED; 2], "{} {}", one.1, two.1);
                assert_ne!(one.1["id"], two.1["id"]);
            }
            // What the second of two assignments does when the first has
            // committed between its look and its own.
            let key_id = serving.person_key(actor()?).await?;
            let person = actor()?;
            let keys = serving.keys()?;
            assert_eq!(
                keys.assign_or_take(&serving.gateway.store, person).await,
                Some(key_id)
            );
            serving.stop().await
        };
        stopped?;
    }
    Ok(())
}

/// A key is given back only if the store surely holds no row for it.
#[tokio::test]
async fn a_reserved_key_is_given_back_only_without_a_row() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        // Another person's key shows that keys are ready.
        serving.person_key(other_actor()?).await?;
        let keys = serving.keys()?;
        let (key_id, digest) = keys.reserve().ok_or("no key was ready")?;
        keys.give_back_unless_stored(&serving.gateway.store, key_id)
            .await;
        assert_eq!(keys.reserve(), Some((key_id, digest)));
        // The status goes away before a step on the key file is told.
        assert_eq!(format!("{keys:?}"), "ResidentKeysV1 { .. }");
        // The lock keeps the upkeep from writing it again meanwhile.
        let running = keys.lock();
        keys.remove_status();
        assert!(!host.paths().status_file.exists());
        drop(running);

        let person = actor()?;
        in_executor(&serving.gateway.store, move |rows| {
            let highest = rows.resident_highest_time()?;
            rows.assign_resident_person_key(key_id, person, digest, highest)
        })
        .await
        .ok_or("not assigned")?;
        keys.give_back_unless_stored(&serving.gateway.store, key_id)
            .await;
        assert_ne!(keys.reserve().map(|(next, _)| next), Some(key_id));
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A start whose deletion log is full keeps what it can't log: the key stays
/// pending, and the Gateway serves. A key that found no room isn't tried again
/// before the key file is written.
#[tokio::test]
async fn a_start_with_a_full_log_leaves_the_key_pending() -> TestResult {
    let host = Host::new()?;
    let key_id = {
        let serving = host.serve()?;
        let key_id = serving.person_key(actor()?).await?;
        // The erasure can't delete the key, so no entry names it.
        fs::set_permissions(host.state.path(), Permissions::from_mode(0o500))?;
        serving.erase("private-subject-data").await?;
        host.status_with("Keys that an erasure can't delete: 1, since")
            .await?;
        serving.stop().await.map(|()| key_id)
    };
    let key_id = key_id?;
    fs::set_permissions(host.state.path(), Permissions::from_mode(0o700))?;
    // One entry so large that no other fits beside it, so the start can't log
    // the erasure.
    host.log(ResidentDeletionV1::RetentionEnded {
        room: actor()?,
        key_ids: (1..=3_500_000_u32)
            .map(|index| u128::from(index).to_be_bytes())
            .collect(),
    })?;

    // The start check alone: a serving host tries the key again and again.
    let (mut bound, source) = host.bound_source()?;
    let keys = source.hold(&mut bound)?.ok_or("no resident keys")?;

    assert!(!keys.repeating.load(Ordering::Acquire));
    assert!(host.holds(key_id)?);
    let row = in_host_store(&mut bound, |store| store.resident_key(key_id))?;
    assert_eq!(
        row.map(|row| row.state),
        Some(ResidentKeyStateV1::DestructionPending)
    );

    let person = actor()?;
    let identity = ResidentErasureIdentityV1 {
        request: ErasureReferenceV1::from_digest([7; 32]),
        erasure_id: Ulid::from_bytes([7; 16]),
        person,
        class: ResidentErasureClassV1::PrivateSubjectData,
    };
    let removal = |erasure| ResidentPersonKeyRemovalV1 {
        key_id,
        person,
        erasure,
    };
    assert_eq!(
        keys.remove_person_key(&removal(Some((identity, WallTime::now())))),
        Err(ResidentKeyRemovalErrorV1::DoesNotFit)
    );
    // Until the file is written again, the key is not tried: neither the
    // status is written nor the log asked.
    fs::remove_file(host.paths().status_file)?;
    assert_eq!(
        keys.remove_person_key(&removal(None)),
        Err(ResidentKeyRemovalErrorV1::DoesNotFit)
    );
    assert!(!host.paths().status_file.exists());
    Ok(())
}

/// A log that ends a permission refuses the start before anything is written.
#[tokio::test]
async fn a_start_refused_for_an_ended_permission_writes_nothing() -> TestResult {
    let host = Host::new()?;
    host.serve()?.stop().await?;
    host.log(ResidentDeletionV1::PermissionEnded {
        room: actor()?,
        person: other_actor()?,
        key_id: None,
        grant_timeline: TimelineId::from_ulid(Ulid::from_bytes([3; 16])),
        grant_event: EventId::from_ulid(Ulid::from_bytes([4; 16])),
        grant_digest: Hash::from_bytes([5; 32]),
        cause: ResidentEndCauseV1::Revoked,
    })?;
    let sealed = fs::read(host.key_file_path())?;
    let rows = host.resident_rows()?;
    assert!(!rows.is_empty());

    let refused = host.serve().err().ok_or("the start was not refused")?;
    assert_eq!(
        refused.downcast_ref::<ResidentServeErrorV1>(),
        Some(&ResidentServeErrorV1::PermissionEnded)
    );
    assert_eq!(fs::read(host.key_file_path())?, sealed);
    assert_eq!(host.resident_rows()?, rows);
    Ok(())
}

/// A job that is kept and never run, so it never answers: a disk that hangs.
fn hang(job: PlaceJobV1) {
    static HUNG: Mutex<Vec<PlaceJobV1>> = Mutex::new(Vec::new());
    HUNG.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(job);
}

/// A second place that hangs at the start is away: the Gateway serves, gives
/// keys and destroys them all the same.
#[tokio::test]
async fn a_start_does_not_wait_for_a_hung_second_place() -> TestResult {
    let host = Host::new()?;
    host.back_up()?;
    let stopped = {
        let serving = host.serve_with(ResidentPlaceRunnerV1 {
            run: hang,
            start_limit: TICK,
        })?;
        let key_id = serving.person_key(actor()?).await?;
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        assert!(!host.holds(key_id)?);
        host.status_with("Copy job: out since").await?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A copy that hangs while the Gateway serves holds up nothing else: the
/// repeat is noted as done and the routes open.
#[tokio::test]
async fn a_hung_copy_does_not_keep_the_town_closed() -> TestResult {
    static JOBS: AtomicUsize = AtomicUsize::new(0);
    // The start's look answers, and every later job hangs.
    fn hang_after_the_start(job: PlaceJobV1) {
        if JOBS.fetch_add(1, Ordering::SeqCst) == 0 {
            detached(job);
        } else {
            hang(job);
        }
    }
    let host = Host::new()?;
    host.back_up()?;
    host.put_back_before_an_erasure().await?;
    let stopped = {
        let serving = host.serve_with(ResidentPlaceRunnerV1 {
            run: hang_after_the_start,
            start_limit: Duration::from_mins(1),
        })?;
        eventually!("no copy was tried", JOBS.load(Ordering::SeqCst) > 1);
        let again = serving.erase("private-subject-data").await?;
        serving.receipted(&again).await?;
        eventually!(
            "the routes stayed closed",
            serving.status_of("/v1/ledger").await? == StatusCode::OK
        );
        host.status_with("Copy job: out since").await?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A job on the second place that is lost, as when its thread can't be made,
/// answers nothing: no copy is written, and it is tried again after a pause.
#[tokio::test]
async fn a_lost_copy_job_writes_no_copy() -> TestResult {
    static JOBS: AtomicUsize = AtomicUsize::new(0);
    // The two looks answer, and every later job is lost.
    fn lose_the_later_jobs(job: PlaceJobV1) {
        if JOBS.fetch_add(1, Ordering::SeqCst) < 2 {
            detached(job);
        } else {
            drop(job);
        }
    }
    let host = Host::new()?;
    host.back_up()?;
    let stopped = {
        let serving = host.serve_with(ResidentPlaceRunnerV1 {
            run: lose_the_later_jobs,
            start_limit: Duration::from_mins(1),
        })?;
        let keys = serving.keys()?;
        eventually!(
            "the lost copy wasn't counted as failed",
            keys.lock().holder.status().next_copy_try > Some(WallTime::now())
        );
        // A begun copy holds unconfirmed keys back.
        assert_eq!(
            serving.gateway.resident_person_key(actor()?).await,
            Err(ResidentPersonKeyErrorV1::Unavailable)
        );
        assert!(!host.place.path().join("resident-keys.v1.copy").exists());
        // A create that waits for a key is told to retry.
        let (status, problem) = serving.create_preference().await?;
        assert_eq!(
            (status, problem["code"].as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("temporarily-unavailable")
            )
        );
        // So is a Timeline of the actor's own, which is sealed under that key.
        let body = Some(json!({"name": "governed"}));
        let (status, problem) = call(&serving.app, "POST", "/v1/timelines", body).await?;
        assert_eq!(
            (status, problem["code"].as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("temporarily-unavailable")
            ),
            "{problem}"
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// What a store doesn't take is kept for the next wake, and what it doesn't
/// answer leaves what the status says.
#[tokio::test]
async fn a_store_that_answers_nothing_loses_no_note() -> TestResult {
    let host = Host::new()?;
    let Serving {
        gateway,
        driver,
        app,
    } = host.serve()?;
    let keys = Arc::clone(keys_of(&gateway)?);
    // Without the upkeep, only this test takes and gives notes.
    driver.stop().await;
    // A store without an erasure host runs no step.
    let bare = Gateway::new(Box::new(MemoryStore::default()));
    let file_id = keys.lock().file_id;
    let note = ResidentFileNoteV1 {
        file: ResidentNotedFileV1 {
            file_id,
            number: None,
        },
        logged_erasures: Vec::new(),
        logged_grants: Vec::new(),
    };
    keys.lock().notes = vec![note.clone(), note];
    keys.note_files(&bare.store).await;
    assert_eq!(keys.lock().notes.len(), 2);
    keys.note_files(&gateway.store).await;
    assert!(keys.lock().notes.is_empty());

    keys.lock().erasures_refused = Some(ResidentErasureRefusalV1::OperatorClosed);
    keys.read_admissions(&bare.store).await;
    assert_eq!(
        keys.lock().erasures_refused,
        Some(ResidentErasureRefusalV1::OperatorClosed)
    );
    keys.read_admissions(&gateway.store).await;
    assert_eq!(keys.lock().erasures_refused, None);
    drop(app);
    gateway.shutdown().await?;
    // A store that is shut down gives no person key, and ends the upkeep.
    assert_eq!(
        gateway.resident_person_key(actor()?).await,
        Err(ResidentPersonKeyErrorV1::Unavailable)
    );
    let upkeep = keep_resident_keys(Some(keys), gateway.store.downgrade(), TICK, Arc::default());
    tokio::time::timeout(Duration::from_mins(1), upkeep).await?;
    Ok(())
}

/// A start waits for another holder of the key file, such as the status
/// command.
#[tokio::test]
async fn a_start_waits_for_a_held_key_file() -> TestResult {
    let host = Host::new()?;
    let config = || key_config(host.state.path().to_path_buf(), Vec::new(), None);
    let held = ResidentKeyHolder::open(config(), Zeroizing::new(KEY))?;
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        drop(held);
    });
    let stopped = {
        let serving = host.serve()?;
        release.join().map_err(|_| "the holding thread panicked")?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// The status says that the operator closed erasure admissions.
#[tokio::test]
async fn the_status_says_why_erasure_requests_are_refused() -> TestResult {
    let host = Host::new()?;
    crate::erasure_admissions::execute(&["close".to_owned(), host.world.fixture.path.clone()])?;
    let stopped = {
        let serving = host.serve()?;
        host.status_with("New erasure requests: refused, because the operator closed admissions")
            .await?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A Gateway without resident keys has no person key and nothing to look
/// after.
#[tokio::test]
async fn a_gateway_without_resident_keys_has_no_person_key() -> TestResult {
    let gateway = Gateway::new(Box::new(MemoryStore::default()));
    assert_eq!(
        gateway.resident_person_key(actor()?).await,
        Err(ResidentPersonKeyErrorV1::NoKeyFile)
    );
    keep_resident_keys(None, gateway.store.downgrade(), TICK, Arc::default()).await;
    drop(gateway);
    Ok(())
}

/// A start whose database has noted a key file that is gone is refused.
#[tokio::test]
async fn a_lost_key_file_refuses_the_start() -> TestResult {
    let host = Host::new()?;
    host.serve()?.stop().await?;
    fs::remove_file(host.key_file_path())?;
    let refused = host.serve().err().ok_or("the start was not refused")?;
    assert_eq!(
        refused.downcast_ref::<ResidentServeErrorV1>(),
        Some(&ResidentServeErrorV1::Refused(
            ResidentStartRefusalV1::KeyFileLostOrOld
        ))
    );
    Ok(())
}

/// A copy at the second place that isn't ours to replace refuses the start,
/// and stays as it is.
#[tokio::test]
async fn a_foreign_copy_refuses_the_start() -> TestResult {
    let host = Host::new()?;
    host.back_up()?;
    let copy = host.place.path().join("resident-keys.v1.copy");
    fs::write(&copy, b"another")?;
    fs::set_permissions(&copy, Permissions::from_mode(0o600))?;
    let refused = host.serve().err().ok_or("the start was not refused")?;
    assert_eq!(
        refused.downcast_ref::<ResidentServeErrorV1>(),
        Some(&ResidentServeErrorV1::Refused(
            ResidentStartRefusalV1::CopyNotOurs
        ))
    );
    assert_eq!(fs::read(&copy)?, b"another");
    Ok(())
}

/// A host whose resident keys were never switched on serves without them.
#[tokio::test]
async fn a_host_without_a_key_file_serves_without_resident_keys() -> TestResult {
    let host = Host::switched_off()?;
    let stopped = {
        let serving = host.serve()?;
        assert_eq!(
            serving.gateway.resident_person_key(actor()?).await,
            Err(ResidentPersonKeyErrorV1::NoKeyFile)
        );
        assert!(!host.key_file_path().exists());
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A key file that the unit has no credential for refuses the start.
#[test]
fn a_start_without_the_file_key_is_refused() -> TestResult {
    let host = Host::new()?;
    let (mut bound, mut source) = host.bound_source()?;
    source.credential_directory = host.other.path().to_path_buf();
    assert_eq!(
        source.hold(&mut bound).err(),
        Some(ResidentServeErrorV1::NoCredential)
    );
    Ok(())
}

/// A start whose database step fails is refused. Once the database is mended,
/// the start goes through.
#[test]
fn a_start_whose_database_step_fails_is_refused() -> TestResult {
    // A note that can't be read, and a database that takes no change.
    let faults = [
        (
            "INSERT INTO resident_records (kind, record_key, record) VALUES (9, x'00', x'ff')",
            "DELETE FROM resident_records WHERE kind = 9",
        ),
        (
            "CREATE TRIGGER deny BEFORE INSERT ON resident_records
             BEGIN SELECT RAISE(ABORT, 'denied'); END",
            "DROP TRIGGER deny",
        ),
    ];
    let host = Host::new()?;
    for (fault, mended) in faults {
        let (mut bound, source) = host.bound_source()?;
        host.sql(fault)?;
        assert_eq!(
            source.hold(&mut bound).err(),
            Some(ResidentServeErrorV1::Store),
            "{fault}"
        );
        host.sql(mended)?;
    }
    let (mut bound, source) = host.bound_source()?;
    assert!(source.hold(&mut bound)?.is_some());
    Ok(())
}

/// A start that stops at a person's row is finished by the next one.
#[tokio::test]
async fn a_start_that_cant_change_a_persons_row_is_finished_later() -> TestResult {
    let host = Host::new()?;
    let (key_id, _) = host.put_back_before_an_erasure().await?;
    {
        let (mut bound, source) = host.bound_source()?;
        // The key rows are the records of kind 0.
        host.sql(
            "CREATE TRIGGER deny BEFORE INSERT ON resident_records WHEN NEW.kind = 0
             BEGIN SELECT RAISE(ABORT, 'denied'); END",
        )?;
        assert_eq!(
            source.hold(&mut bound).err(),
            Some(ResidentServeErrorV1::Store)
        );
        // The database step before it has committed.
        assert_eq!(in_host_store(&mut bound, noted_repeats)?, 1);
        host.sql("DROP TRIGGER deny")?;
    }

    let stopped = {
        let serving = host.serve()?;
        assert_eq!(
            serving.row_state(key_id).await,
            Some(ResidentKeyStateV1::Destroyed)
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A Gateway that stops between the receipt of a repeat and the end of its
/// note ends the note at its next start.
#[tokio::test]
async fn a_start_ends_the_note_of_a_repeat_that_is_done() -> TestResult {
    let host = Host::new()?;
    host.put_back_before_an_erasure().await?;
    let stopped = {
        let serving = host.serve()?;
        // Without its list the upkeep leaves the note in the store, as a stop
        // right after the receipt does.
        serving.keys()?.lock().repeats.clear();
        let again = serving.erase("private-subject-data").await?;
        serving.receipted(&again).await?;
        assert_eq!(
            in_executor(&serving.gateway.store, noted_repeats).await,
            Some(1)
        );
        serving.stop().await
    };
    stopped?;
    {
        let (mut bound, source) = host.bound_source()?;
        // A note that can't be ended refuses the start.
        host.sql(
            "CREATE TRIGGER deny BEFORE DELETE ON resident_records WHEN OLD.kind = 9
             BEGIN SELECT RAISE(ABORT, 'denied'); END",
        )?;
        assert_eq!(
            source.hold(&mut bound).err(),
            Some(ResidentServeErrorV1::Store)
        );
        host.sql("DROP TRIGGER deny")?;
    }

    let stopped = {
        let serving = host.serve()?;
        assert!(host.status().contains("Erasures still to be repeated: 0"));
        assert_eq!(
            in_executor(&serving.gateway.store, noted_repeats).await,
            Some(0)
        );
        assert_eq!(serving.status_of("/v1/ledger").await?, StatusCode::OK);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A start that can't write the key file is refused, and changes nothing.
#[test]
fn a_start_that_cant_write_the_key_file_is_refused() -> TestResult {
    static STATE: Mutex<Option<PathBuf>> = Mutex::new(None);
    // The look runs after the file is opened and before it is written.
    fn close_the_directory(job: PlaceJobV1) {
        let state = STATE.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(state) = state {
            fs::set_permissions(state, Permissions::from_mode(0o500)).ok();
        }
        detached(job);
    }
    let host = Host::new()?;
    host.back_up()?;
    let rows = host.resident_rows()?;
    let sealed = fs::read(host.key_file_path())?;
    let (mut bound, mut source) = host.bound_source()?;
    source.place = ResidentPlaceRunnerV1 {
        run: close_the_directory,
        start_limit: Duration::from_mins(1),
    };
    *STATE.lock().unwrap_or_else(PoisonError::into_inner) = Some(host.state.path().to_path_buf());
    let refused = source.hold(&mut bound).err();
    fs::set_permissions(host.state.path(), Permissions::from_mode(0o700))?;
    assert_eq!(
        refused,
        Some(ResidentServeErrorV1::KeyFile(
            ResidentKeyErrorV1::NotWritten
        ))
    );
    assert_eq!(fs::read(host.key_file_path())?, sealed);
    assert_eq!(host.resident_rows()?, rows);
    Ok(())
}

/// The step that ends a start comes after the database steps. A start that
/// can't write it is refused, and the next one ends it.
#[test]
fn a_start_that_cant_end_its_key_file_is_refused() -> TestResult {
    let host = Host::new()?;
    let (mut bound, source) = host.bound_source()?;
    let key_file = host.key_file_path();
    let before = fs::metadata(&key_file)?.ino();
    // The database step of the start waits for this writer.
    let writer = rusqlite::Connection::open(&host.world.fixture.path)?;
    writer.execute_batch("BEGIN IMMEDIATE")?;
    let state = host.state.path().to_path_buf();
    let path = key_file.clone();
    let watcher = std::thread::spawn(move || {
        // The first file step is done once the file is another one.
        let deadline = std::time::Instant::now() + Duration::from_mins(1);
        while fs::metadata(&path).is_ok_and(|file| file.ino() == before)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        let closed = fs::set_permissions(state, Permissions::from_mode(0o500));
        drop(writer);
        closed
    });
    let refused = source.hold(&mut bound).err();
    watcher
        .join()
        .map_err(|_| "the watching thread panicked")??;
    fs::set_permissions(host.state.path(), Permissions::from_mode(0o700))?;
    assert_eq!(
        refused,
        Some(ResidentServeErrorV1::KeyFile(
            ResidentKeyErrorV1::NotWritten
        ))
    );
    assert_ne!(fs::metadata(&key_file)?.ino(), before);
    drop(bound);

    let (mut bound, source) = host.bound_source()?;
    assert!(source.hold(&mut bound)?.is_some());
    Ok(())
}

/// A key whose hand-out can't be written isn't given. Its assignment stays,
/// and it is given once the key file can be written.
#[tokio::test]
async fn a_key_is_given_only_once_its_hand_out_is_written() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let keys = serving.keys()?;
        eventually!(
            "no key was ready",
            keys.reserve()
                .map(|(key, _)| keys.lock().holder.give_back(key))
                .is_some()
        );
        let (ready, _) = keys.reserve().ok_or("no key was ready")?;
        keys.lock().holder.give_back(ready);
        let person = actor()?;

        fs::set_permissions(host.state.path(), Permissions::from_mode(0o500))?;
        assert_eq!(
            serving.gateway.resident_person_key(person).await,
            Err(ResidentPersonKeyErrorV1::Unavailable)
        );
        let row = in_executor(&serving.gateway.store, move |rows| rows.resident_key(ready))
            .await
            .flatten()
            .ok_or("the key has no row")?;
        assert!(matches!(
            row.assignment,
            ResidentKeyAssignmentV1::PersonData { person: of, .. } if of == person
        ));
        fs::set_permissions(host.state.path(), Permissions::from_mode(0o700))?;
        assert_eq!(serving.gateway.resident_person_key(person).await, Ok(ready));
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A look that is lost writes no copy either, and is tried again after a
/// pause.
#[tokio::test]
async fn a_lost_look_writes_no_copy() -> TestResult {
    static JOBS: AtomicUsize = AtomicUsize::new(0);
    // The start's look answers, and every later job is lost.
    fn lose_the_later_jobs(job: PlaceJobV1) {
        if JOBS.fetch_add(1, Ordering::SeqCst) == 0 {
            detached(job);
        } else {
            drop(job);
        }
    }
    let host = Host::new()?;
    host.back_up()?;
    let stopped = {
        let serving = host.serve_with(ResidentPlaceRunnerV1 {
            run: lose_the_later_jobs,
            start_limit: Duration::from_mins(1),
        })?;
        let keys = serving.keys()?;
        eventually!(
            "the lost look wasn't counted as failed",
            keys.lock().holder.status().next_copy_try > Some(WallTime::now())
        );
        assert!(!host.place.path().join("resident-keys.v1.copy").exists());
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A copy that is in place isn't confirmed while the key file can't note it.
#[tokio::test]
async fn a_copy_that_cant_be_noted_is_not_confirmed() -> TestResult {
    static JOBS: AtomicUsize = AtomicUsize::new(0);
    static WRITE: Mutex<Option<PlaceJobV1>> = Mutex::new(None);
    // The two looks answer, and the write waits for the test.
    fn hold_the_write(job: PlaceJobV1) {
        if JOBS.fetch_add(1, Ordering::SeqCst) < 2 {
            detached(job);
        } else {
            *WRITE.lock().unwrap_or_else(PoisonError::into_inner) = Some(job);
        }
    }
    let host = Host::new()?;
    host.back_up()?;
    let stopped = {
        let serving = host.serve_with(ResidentPlaceRunnerV1 {
            run: hold_the_write,
            start_limit: Duration::from_mins(1),
        })?;
        let keys = serving.keys()?;
        eventually!(
            "no copy was begun",
            WRITE
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_some()
        );
        let write = WRITE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or("no write job")?;
        // Closing the directory during the write of the first keys would close
        // the holder.
        eventually!("no key was made", !host.key_file()?.shared.keys.is_empty());

        fs::set_permissions(host.state.path(), Permissions::from_mode(0o500))?;
        write();
        eventually!(
            "the copy wasn't counted as failed",
            keys.lock().holder.status().next_copy_try > Some(WallTime::now())
        );
        assert_eq!(keys.lock().holder.status().confirmed_number, None);
        assert!(host.place.path().join("resident-keys.v1.copy").exists());
        fs::set_permissions(host.state.path(), Permissions::from_mode(0o700))?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// Every refusal of the start check says what the operator can do.
#[test]
fn every_refused_start_says_the_next_step() {
    use ResidentStartRefusalV1 as Refusal;

    for (refusal, next) in [
        (Refusal::ResidentStoreDamaged, "use another database."),
        (
            Refusal::KeyFileLostOrOld,
            "If a restore was begun, run it again",
        ),
        (Refusal::CopyNotOurs, "restore from that copy, or remove it"),
        (Refusal::DatabaseTooOld, "use a newer database"),
        (Refusal::UnknownHandedOutKeys(2), "confirm-database"),
        (Refusal::KeysLost(2), "restore, or start again"),
    ] {
        let said = ResidentServeErrorV1::Refused(refusal).to_string();
        assert!(said.starts_with(&refusal.to_string()), "{said}");
        assert!(said.contains(next), "{said}");
    }
}

#[tokio::test]
async fn without_local_erasure_a_host_with_resident_keys_refuses_to_serve() -> TestResult {
    let host = Host::new()?;
    let paths = host.paths();
    let database = Some(host.world.fixture.path.as_str());
    let required = Err(ResidentServeErrorV1::ErasureRequired);

    fs::write(&paths.status_file, "earlier")?;
    assert_eq!(prepare_resident_serve(&paths, database, true), Ok(()));
    assert!(!paths.status_file.exists());
    assert_eq!(prepare_resident_serve(&paths, database, false), required);
    assert_eq!(prepare_resident_serve(&paths, None, false), required);

    // Without the key file, a database that noted none is served.
    fs::remove_file(host.key_file_path())?;
    assert_eq!(prepare_resident_serve(&paths, database, false), Ok(()));
    assert_eq!(prepare_resident_serve(&paths, None, false), Ok(()));
    let missing = text(&host.other.path().join("missing.db"))?;
    assert_eq!(
        prepare_resident_serve(&paths, Some(&missing), false),
        Ok(())
    );

    host.command(&["switch-on", &host.world.fixture.path])?;
    host.serve()?.stop().await?;
    fs::remove_file(host.key_file_path())?;
    assert_eq!(prepare_resident_serve(&paths, database, false), required);

    rusqlite::Connection::open(&host.world.fixture.path)?.execute(
        "UPDATE resident_records SET record = x'ff' WHERE kind = 1 AND record_key = x'00'",
        [],
    )?;
    assert_eq!(
        prepare_resident_serve(&paths, database, false),
        Err(ResidentServeErrorV1::Store)
    );
    Ok(())
}

#[test]
fn the_key_file_is_read_only_with_its_file_key() -> TestResult {
    let host = Host::new()?;
    let config = || key_config(host.state.path().to_path_buf(), Vec::new(), None);
    let units = private(None)?;
    let unreadable = |directory: &Path| -> TestResult<bool> {
        let (holder, state) = read_key_file(config, directory)?;
        Ok(holder.is_none() && matches!(state, ResidentFileStateV1::Unreadable))
    };
    assert_eq!(
        read_key_file(config, units.path()).err(),
        Some(ResidentServeErrorV1::NoCredential)
    );
    credential(units.path(), &[1; 32])?;
    assert!(unreadable(units.path())?);
    let short = private(None)?;
    credential(short.path(), &[1; 3])?;
    assert_eq!(
        read_key_file(config, short.path()).err(),
        Some(ResidentServeErrorV1::Credential)
    );
    let (holder, state) = read_key_file(config, host.commands.path())?;
    assert!(holder.is_some() && matches!(state, ResidentFileStateV1::Read(_)));
    drop(holder);

    // While another holds the file, the start waits, and then refuses.
    let held = ResidentKeyHolder::open(config(), Zeroizing::new(KEY))?;
    assert_eq!(
        open_waiting(config, &Zeroizing::new(KEY), 0).err(),
        Some(ResidentKeyErrorV1::Busy)
    );
    assert_eq!(
        read_key_file(config, host.commands.path()).err(),
        Some(ResidentServeErrorV1::KeyFile(ResidentKeyErrorV1::Busy))
    );
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        drop(held);
    });
    assert!(open_waiting(config, &Zeroizing::new(KEY), 100).is_ok());
    release.join().map_err(|_| "the holding thread panicked")?;

    fs::remove_file(host.key_file_path())?;
    let (holder, state) = read_key_file(config, host.commands.path())?;
    assert!(holder.is_none() && matches!(state, ResidentFileStateV1::Missing));
    Ok(())
}

fn facts_with(deletion: ResidentDeletionV1) -> ResidentFileStateV1 {
    ResidentFileStateV1::Read(ResidentFileFactsV1 {
        holder: ResidentHolderV1::Gateway,
        file_id: [1; 16],
        number: 1,
        dropped_through: 0,
        just_restored: false,
        keys: Vec::new(),
        log: vec![ResidentLogFactV1 {
            entry: ResidentLogEntryV1 {
                number: 1,
                time: WallTime::from_micros(1),
                deletion,
            },
            held: false,
        }],
        confirmed_number: None,
        stands_in: false,
        backup: false,
    })
}

#[test]
fn a_log_that_ends_a_permission_refuses_the_start() -> TestResult {
    let room = actor()?;
    assert_eq!(
        refuse_permission_ends(&ResidentFileStateV1::Missing),
        Ok(())
    );
    let retention = ResidentDeletionV1::RetentionEnded {
        room,
        key_ids: Vec::new(),
    };
    assert_eq!(refuse_permission_ends(&facts_with(retention)), Ok(()));
    let ended = ResidentDeletionV1::PermissionEnded {
        room,
        person: other_actor()?,
        key_id: None,
        grant_timeline: TimelineId::from_ulid(Ulid::from_bytes([3; 16])),
        grant_event: EventId::from_ulid(Ulid::from_bytes([4; 16])),
        grant_digest: Hash::from_bytes([5; 32]),
        cause: ResidentEndCauseV1::Revoked,
    };
    assert_eq!(
        refuse_permission_ends(&facts_with(ended)),
        Err(ResidentServeErrorV1::PermissionEnded)
    );
    Ok(())
}

#[test]
fn a_start_changes_a_person_row_and_its_record() -> TestResult {
    let directory = private(None)?;
    let path = text(&directory.path().join("gateway.db"))?;
    bind_test_store(
        &mut SqliteStore::open(&path)?,
        GatewayModeProfileIdV1::Local,
    )?;
    let mut store = SqliteStore::open(&path)?;
    attach_offline_writer_v1(&mut store)?;
    store.init_erasure_store_identity(Hash::from_bytes([1; 32]))?;
    let logged = Hash::from_bytes([9; 32]);
    let assign = |store: &mut SqliteStore, n: u8| -> TestResult<[u8; 16]> {
        let person = EntityId::from_ulid(Ulid::from_bytes([n; 16]));
        let digest = Hash::from_bytes([n; 32]);
        store.assign_resident_person_key([n; 16], person, digest, WallTime::from_micros(0))?;
        Ok([n; 16])
    };
    let lost = assign(&mut store, 2)?;
    let named = assign(&mut store, 3)?;
    let pending = assign(&mut store, 4)?;
    store.begin_resident_person_key_destruction(
        pending,
        ResidentPersonDestructionV1::LogEntry(logged),
    )?;
    for action in [
        ResidentRegistryActionV1 {
            key_id: lost,
            lost: true,
            log_entry: None,
        },
        ResidentRegistryActionV1 {
            key_id: named,
            lost: false,
            log_entry: Some(logged),
        },
        ResidentRegistryActionV1 {
            key_id: pending,
            lost: false,
            log_entry: None,
        },
    ] {
        change_person_row(&mut store, &action)?;
        let row = store.resident_key(action.key_id)?.ok_or("no row")?;
        assert_eq!(row.state, ResidentKeyStateV1::Destroyed);
        assert_eq!(row.lost, action.lost);
        if action.log_entry.is_some() {
            assert_eq!(
                row.reason,
                Some(ResidentDestructionReasonV1::LogEntry(logged))
            );
        }
    }
    Ok(())
}

#[test]
fn a_start_says_what_it_left_behind() {
    let mut left = ResidentStartLeftV1 {
        entries: Vec::new(),
        keys: vec![[1; 16], [2; 16]],
    };
    assert_eq!(left_line(&left), None);
    left.entries.push(ResidentDeletionV1::RetentionEnded {
        room: EntityId::from_ulid(Ulid::from_bytes([3; 16])),
        key_ids: Vec::new(),
    });
    assert_eq!(
        left_line(&left).as_deref(),
        Some("piglor-gateway resident keys: the deletion log is full; 1 deletions are not logged and 2 keys stay")
    );
    assert_eq!(
        record_line(ResidentKeyErrorV1::Busy),
        format!("piglor-gateway resident keys: {}", ResidentKeyErrorV1::Busy)
    );
    let mut out = Vec::new();
    announce(&mut out, None);
    assert!(out.is_empty());
    announce(&mut out, Some("left".to_owned()));
    assert_eq!(out, b"left\n");
}

#[test]
fn the_noted_number_is_that_of_the_same_key_file() {
    let file = |id: u8, number: u64| ResidentNotedFileV1 {
        file_id: [id; 16],
        number: NonZeroU64::new(number),
    };
    let noted = [file(1, 3), file(2, 7)];
    assert_eq!(number_noted_for(&noted, [2; 16]), NonZeroU64::new(7));
    assert_eq!(number_noted_for(&noted, [9; 16]), None);
}

#[test]
fn the_refused_keys_of_the_status_are_counted_from_the_first() {
    let mut refused = BTreeMap::new();
    assert_eq!(refused_keys(&refused, 5), None);
    for (key_id, since, log_full) in [([1; 16], 20, false), ([2; 16], 10, true)] {
        refused.insert(
            key_id,
            RefusedKeyV1 {
                since: WallTime::from_micros(since),
                no_room_at: log_full.then_some(1),
            },
        );
    }
    let expected = ResidentRefusedKeysV1 {
        count: 2,
        since: WallTime::from_micros(10),
        log_full: true,
        bundle_until: Some(WallTime::from_micros(5_000_000)),
    };
    assert_eq!(refused_keys(&refused, 5), Some(expected));
    assert_eq!(
        refused_keys(&refused, 0),
        Some(ResidentRefusedKeysV1 {
            bundle_until: None,
            ..expected
        })
    );
    refused.remove(&[2; 16]);
    assert_eq!(
        refused_keys(&refused, 0).map(|keys| keys.log_full),
        Some(false)
    );
}

#[test]
fn only_a_deletion_that_does_not_fit_is_told_as_a_full_log() {
    assert_eq!(
        removal_error(ResidentKeyErrorV1::DeletionDoesNotFit),
        ResidentKeyRemovalErrorV1::DoesNotFit
    );
    assert_eq!(
        removal_error(ResidentKeyErrorV1::NotWritten),
        ResidentKeyRemovalErrorV1::Unavailable
    );
}

#[test]
fn only_health_and_the_erasure_routes_stay_open() {
    for path in ["/health", "/v1/me/erasures", "/v1/me/erasures/01"] {
        assert!(open_while_repeating(path), "{path}");
    }
    for path in ["/", "/healthz", "/v1/me/erasuresx", "/v1/session"] {
        assert!(!open_while_repeating(path), "{path}");
    }
    for (_, path) in PROTECTED_ROUTES {
        assert_eq!(
            open_while_repeating(path),
            path.starts_with("/v1/me/erasures"),
            "{path}"
        );
    }
}

#[test]
fn the_status_tells_the_two_refusals_of_new_erasures() {
    assert_eq!(
        refusal_of(Err(LocalErasureSubmitErrorV1::OperatorClosed)),
        Some(ResidentErasureRefusalV1::OperatorClosed)
    );
    assert_eq!(
        refusal_of(Err(LocalErasureSubmitErrorV1::AdmissionsClosed)),
        Some(ResidentErasureRefusalV1::TrustExpired)
    );
    assert_eq!(refusal_of(Err(LocalErasureSubmitErrorV1::Unserved)), None);
    assert_eq!(refusal_of(Ok(())), None);
}

/// The default paths are those of the serve unit.
#[test]
fn a_serve_looks_for_the_keys_where_the_unit_keeps_them() {
    let paths = ResidentPathsV1::default();
    assert_eq!(paths.state_directory, Path::new("/var/lib/pigloros"));
    assert_eq!(
        paths.status_file,
        Path::new("/run/pigloros/resident-keys.status.v1")
    );
    assert_eq!(
        paths.binding_note,
        Path::new("/etc/pigloros/resident-keys.credential")
    );
    let config: ResidentKeyConfigV1 = key_config(paths.state_directory, Vec::new(), None);
    assert_eq!(config.holder, ResidentHolderV1::Gateway);
    assert!(config.roles.contains(&ResidentRoleV1::PersonData));
}

/// The stored content of the only revision of `host`'s database.
fn stored_content(host: &Host) -> TestResult<Vec<u8>> {
    Ok(
        rusqlite::Connection::open(&host.world.fixture.path)?.query_row(
            "SELECT content FROM gateway_revisions",
            [],
            |row| row.get(0),
        )?,
    )
}

/// The key file opens only a row of a key that it holds.
fn assert_rows_of_other_keys_are_refused(
    keys: &ResidentKeysV1,
    row: ResidentPersonRowKeyV1,
    stored: &[u8],
) {
    assert_eq!(
        keys.open_person_row(&row, &[0xff]).err(),
        Some(ResidentPersonRowErrorV1::Refused)
    );
    let unknown = ResidentPersonRowKeyV1 {
        key_id: [0x5a; 16],
        ..row
    };
    assert_eq!(
        keys.open_person_row(&unknown, stored).err(),
        Some(ResidentPersonRowErrorV1::Unavailable)
    );
    assert_eq!(
        keys.seal_person_row(&unknown, b"content").err(),
        Some(ResidentPersonRowErrorV1::Unavailable)
    );
}

/// A served host keeps a revision as a person row under its subject's key,
/// which the first create assigns. It reads and replays the revision after a
/// restart, and reads it as deleted once an erasure destroyed the key.
#[tokio::test]
async fn a_served_host_keeps_revisions_under_the_person_key() -> TestResult {
    let host = Host::new()?;
    let phase = {
        let serving = host.serve()?;
        let created = serving.created_preference("erasure-1").await?;
        let id = created["id"].as_str().ok_or("no revision id")?;
        let uri = preference_uri(&created)?;
        let stored = stored_content(&host)?;
        assert!(!stored.windows(6).any(|window| window == b"quokka"));
        let row = ResidentPersonRowKeyV1 {
            key_id: serving.person_key(actor()?).await?,
            person: actor()?,
            epoch: PersonRowV1::from_bytes(&stored)?.epoch(),
            revision: GatewayRevisionKeyV1::new(
                GatewayRevisionKindV1::Preference,
                Ulid::from_string(id)?.to_bytes(),
                NonZeroU64::MIN,
            )
            .into(),
        };
        serving.stop().await.map(|()| (created, uri, stored, row))
    };
    let (created, uri, stored, row) = phase?;

    let stopped = {
        let serving = host.serve()?;
        let read = (StatusCode::OK, created);
        assert_eq!(call(&serving.app, "GET", &uri, None).await?, read);
        assert_eq!(serving.create_preference().await?, read);
        assert_rows_of_other_keys_are_refused(serving.keys()?, row, &stored);
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        let (status, problem) = call(&serving.app, "GET", &uri, None).await?;
        assert_eq!(
            (status, problem["code"].as_str()),
            (StatusCode::GONE, Some("deleted"))
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// The status of reading `uri` as `person`.
async fn read_as(app: &Router, person: EntityId, uri: &str) -> TestResult<StatusCode> {
    let request = Request::builder()
        .header("host", "localhost")
        .uri(uri)
        .header(ACTOR_ENTITY_HEADER, person.to_string())
        .body(Body::empty())?;
    Ok(app.clone().oneshot(request).await?.status())
}

/// What the Preference and the `OptionSpec` of these tests say.
const CONTENT: [&str; 6] = [
    "quokka",
    "numbat",
    "Numbat Den",
    "wombat",
    "Wombat Den",
    "bilby",
];

/// An `OptionSpec` create whose first option has the label `label`.
fn option_spec(label: &str) -> Value {
    json!({
        "schema_version": 1,
        "options": [
            {"key": "numbat", "label": label, "tags": ["bilby"]},
            {"key": "wombat", "label": "Wombat Den", "tags": []},
        ],
    })
}

/// The read path of the `OptionSpec` `created`.
fn option_spec_uri(created: &Value) -> TestResult<String> {
    let id = created["id"].as_str().ok_or("no revision id")?;
    Ok(format!("/v1/option-specs/{id}/revisions/1"))
}

/// The read path of the Preference `created`.
fn preference_uri(created: &Value) -> TestResult<String> {
    let id = created["id"].as_str().ok_or("no revision id")?;
    Ok(format!("/v1/preferences/{id}/revisions/1"))
}

/// While the key file can't be written, the erasure holds its subject and the
/// person's key waits to be destroyed. Their revision reads as deleted to them
/// and as absent to another actor, and no revision of theirs is written. After
/// the erasure a new one is written under the next epoch.
#[tokio::test]
async fn a_pending_key_reads_as_erased_until_the_next_epoch() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let uri = preference_uri(&serving.created_preference("first").await?)?;
        let epoch = PersonRowV1::from_bytes(&stored_content(&host)?)?.epoch();
        let key_id = serving.person_key(actor()?).await?;

        fs::set_permissions(host.state.path(), Permissions::from_mode(0o500))?;
        let receipt = serving.erase("private-subject-data").await?;
        eventually!(
            "the key didn't wait for its destruction",
            serving.row_state(key_id).await == Some(ResidentKeyStateV1::DestructionPending)
        );
        assert_eq!(serving.status_of(&uri).await?, StatusCode::GONE);
        let stranger = read_as(&serving.app, other_actor()?, &uri).await?;
        assert_eq!(stranger, StatusCode::NOT_FOUND);
        let (status, problem) = serving.create_preference_under("second").await?;
        assert_eq!(
            (status, problem["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("deleted"))
        );

        fs::set_permissions(host.state.path(), Permissions::from_mode(0o700))?;
        serving.receipted(&receipt).await?;
        serving.created_preference("second").await?;
        let next = PersonRowV1::from_bytes(&stored_content(&host)?)?.epoch();
        assert_eq!(next, epoch + 1);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// The file that the child of
/// [`a_served_revision_shows_in_no_file_or_printed_line`] writes the
/// revision's blind to. It is set only in that child.
const BLIND_FILE: &str = "PIGLOROS_TEST_BLIND_FILE";

/// Whether `output` holds `needle`.
fn shows(output: &[u8], needle: &[u8]) -> bool {
    output.windows(needle.len()).any(|window| window == needle)
}

/// The database, its write-ahead log and the status file hold neither what
/// the Preference and the `OptionSpec` say nor their `blind`s.
async fn assert_files_hide(host: &Host, blinds: &[String]) -> TestResult {
    // The file is away while the Gateway rewrites it.
    let status = host
        .status_with("Keys that an erasure can't delete:")
        .await?;
    let database = &host.world.fixture.path;
    let written = [
        fs::read(database)?,
        fs::read(format!("{database}-wal")).unwrap_or_default(),
        status.into_bytes(),
    ];
    let mut needles: Vec<Vec<u8>> = CONTENT.iter().map(|word| (*word).into()).collect();
    for blind in blinds {
        needles.push(blind.as_bytes().to_vec());
        needles.push(blake3::Hash::from_hex(blind)?.as_bytes().to_vec());
    }
    for bytes in &written {
        for needle in &needles {
            assert!(!shows(bytes, needle), "{needle:?}");
        }
    }
    Ok(())
}

/// Serve a host that creates, reads and erases a Preference and an
/// `OptionSpec`, check its files, and write their blinds to `blind_file`.
async fn serve_a_revision(blind_file: &Path) -> TestResult {
    let host = Host::new()?;
    host.back_up()?;
    let blinds = {
        let serving = host.serve()?;
        let preference = serving.created_preference("first").await?;
        let options = serving.created_option_spec().await?;
        let mut blinds = Vec::new();
        for created in [&preference, &options] {
            blinds.push(created["blind"].as_str().ok_or("no blind")?.to_owned());
        }
        let uris = [preference_uri(&preference)?, option_spec_uri(&options)?];
        for uri in uris {
            assert_eq!(serving.status_of(&uri).await?, StatusCode::OK);
        }
        assert_files_hide(&host, &blinds).await?;
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        assert_files_hide(&host, &blinds).await?;
        serving.stop().await.map(|()| blinds)
    };
    fs::write(blind_file, blinds?.join("\n"))?;
    Ok(())
}

/// Neither the store's files, the status file nor a printed line of a served
/// Gateway shows a revision's content or blind. The Gateway serves in a
/// process of its own, so that what it prints can be read.
#[tokio::test]
async fn a_served_revision_shows_in_no_file_or_printed_line() -> TestResult {
    if let Some(blind_file) = std::env::var_os(BLIND_FILE) {
        return serve_a_revision(Path::new(&blind_file)).await;
    }
    let directory = private(None)?;
    let blind_file = directory.path().join("blind");
    let test = "resident_service::tests::a_served_revision_shows_in_no_file_or_printed_line";
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(BLIND_FILE, &blind_file)
        .output()?;
    let printed = [output.stdout, output.stderr].concat();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&printed)
    );
    // The child ran the scenario, or it wrote no blind.
    let blinds = fs::read_to_string(&blind_file)?;
    assert_eq!(blinds.lines().count(), 2);
    for needle in CONTENT.into_iter().chain(blinds.lines()) {
        assert!(!shows(&printed, needle.as_bytes()), "{needle}");
    }
    Ok(())
}

/// No refusal of a Preference or `OptionSpec` create or read gives its content
/// back.
#[tokio::test]
async fn an_error_answer_holds_no_content() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let preference = preference_uri(&serving.created_preference("first").await?)?;
        let options = option_spec_uri(&serving.created_option_spec().await?)?;
        let weight = |value: Value| json!({"dimension": "quokka", "weight_micro": value});
        let create = |weights: Vec<Value>| Some(json!({"schema_version": 1, "weights": weights}));
        let (preferences, specs) = ("/v1/preferences", "/v1/option-specs");
        let mut twice = option_spec("Numbat Den");
        let mut text = option_spec("Numbat Den");
        twice["options"][1]["key"] = json!("numbat");
        text["options"][0]["lean_hint_micro"] = json!("bilby");
        let refused = [
            // The key of the first request, with other content.
            (preferences, "first", create(vec![weight(json!(7))])),
            (
                preferences,
                "twice",
                create(vec![weight(json!(5)), weight(json!(5))]),
            ),
            (preferences, "text", create(vec![weight(json!("quokka"))])),
            (specs, "options", Some(option_spec("Numbat Hollow"))),
            (specs, "twice-options", Some(twice)),
            (specs, "text-options", Some(text)),
        ];
        let silent = |problem: &Value| {
            let answer = problem.to_string();
            assert!(
                !CONTENT
                    .iter()
                    .chain(&["Numbat Hollow"])
                    .any(|word| answer.contains(word)),
                "{answer}"
            );
        };
        for (uri, key, body) in refused {
            let (status, problem) = call_under(&serving.app, "POST", uri, body, key).await?;
            assert!(status.is_client_error(), "{key}: {status}");
            silent(&problem);
        }

        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        for uri in [preference, options] {
            let (status, problem) = call(&serving.app, "GET", &uri, None).await?;
            assert_eq!(status, StatusCode::GONE);
            silent(&problem);
        }
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// The digest of `value` under `domain`, as someone who knows the contract
/// computes it.
fn guessed(domain: &str, value: Vec<ciborium::Value>) -> TestResult<[u8; 32]> {
    let mut bytes = Vec::new();
    ciborium::into_writer(&ciborium::Value::Array(value), &mut bytes)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(&[0]);
    hasher.update(&bytes);
    Ok(*hasher.finalize().as_bytes())
}

/// Whether the database or its write-ahead log holds `digest`, as bytes or as
/// hex text.
fn stores_digest(host: &Host, digest: [u8; 32]) -> TestResult<bool> {
    let database = &host.world.fixture.path;
    let written = [
        fs::read(database)?,
        fs::read(format!("{database}-wal")).unwrap_or_default(),
    ];
    let hex = blake3::Hash::from_bytes(digest).to_hex();
    Ok(written
        .iter()
        .any(|bytes| shows(bytes, &digest) || shows(bytes, hex.as_bytes())))
}

/// The two digests that the Gateway keeps and the four of a guess.
type Digests = ([[u8; 32]; 2], [[u8; 32]; 4]);

/// The digests that someone computes who knows all of `created` but its blind:
/// first the revision's and the request's with the blind, which the Gateway
/// keeps, then the four that the guess gives without it.
fn guesses_of(
    created: &Value,
    family: &str,
    schema: &str,
    entries: Vec<ciborium::Value>,
) -> TestResult<Digests> {
    use ciborium::Value as Cbor;

    let blind = blake3::Hash::from_hex(created["blind"].as_str().ok_or("no blind")?)?;
    let id = created["id"].as_str().ok_or("no revision id")?;
    let subject = Cbor::Text(actor()?.to_string());
    let entries = Cbor::Array(entries);
    let content = vec![
        Cbor::Text(schema.into()),
        Cbor::Integer(1.into()),
        Cbor::Text(id.into()),
        Cbor::Integer(1.into()),
        Cbor::Null,
        subject.clone(),
        entries.clone(),
    ];
    let request = vec![
        Cbor::Text(schema.into()),
        Cbor::Integer(1.into()),
        Cbor::Null,
        subject,
        entries,
    ];
    let with_blind = |mut parts: Vec<Cbor>| {
        parts.push(Cbor::Bytes(blind.as_bytes().to_vec()));
        parts
    };
    let first = format!("PiglorOS.Gateway{family}Revision.v1");
    let second = format!("PiglorOS.Gateway{family}Revision.v2");
    let kept = [
        guessed(&second, with_blind(content.clone()))?,
        guessed(
            "PiglorOS.GatewayRevisionRequest.v2",
            with_blind(request.clone()),
        )?,
    ];
    // With the blind the guess is exact.
    let shown = blake3::Hash::from_bytes(kept[0]).to_hex();
    assert_eq!(created["digest"].as_str(), Some(shown.as_str()));
    let guesses = [
        guessed(&first, content.clone())?,
        guessed(&second, content)?,
        guessed("PiglorOS.GatewayRevisionRequest.v1", request.clone())?,
        guessed("PiglorOS.GatewayRevisionRequest.v2", request)?,
    ];
    Ok((kept, guesses))
}

/// Someone who guesses the content of a Preference or an `OptionSpec`, and
/// knows all else about its revision but the blind, finds none of the digests
/// of that guess in the store, before the erasure or after it.
#[tokio::test]
async fn a_guess_without_the_blind_matches_no_stored_digest() -> TestResult {
    use ciborium::Value as Cbor;

    let text = |value: &str| Cbor::Text(value.into());
    let weight = Cbor::Array(vec![text("quokka"), Cbor::Integer(5.into())]);
    let option = |key: &str, label: &str, tags: &[&str]| {
        let tags = tags.iter().map(|tag| text(tag)).collect();
        Cbor::Array(vec![
            text(key),
            text(label),
            Cbor::Array(tags),
            Cbor::Null,
            Cbor::Null,
        ])
    };
    let options = vec![
        option("numbat", "Numbat Den", &["bilby"]),
        option("wombat", "Wombat Den", &[]),
    ];
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let preference = serving.created_preference("first").await?;
        let option_spec = serving.created_option_spec().await?;
        let of_preference = guesses_of(
            &preference,
            "Preference",
            "urn:pigloros:gateway:v1:schema:preference-revision",
            vec![weight],
        )?;
        let of_option_spec = guesses_of(
            &option_spec,
            "OptionSpec",
            "urn:pigloros:gateway:v1:schema:option-spec-revision",
            options,
        )?;
        // The search finds what the store does keep.
        for digest in [of_preference.0, of_option_spec.0].concat() {
            assert!(stores_digest(&host, digest)?);
        }
        let guesses = [of_preference.1, of_option_spec.1].concat();
        for guess in &guesses {
            assert!(!stores_digest(&host, *guess)?);
        }
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        for guess in &guesses {
            assert!(!stores_digest(&host, *guess)?);
        }
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A key that waits to be destroyed, while no erasure holds its person's
/// subject, isn't replaced: the write answers a retryable 503.
#[tokio::test]
async fn a_pending_key_of_an_unheld_subject_answers_a_write_with_503() -> TestResult {
    let host = Host::new()?;
    let stopped = {
        let serving = host.serve()?;
        let uri = preference_uri(&serving.created_preference("first").await?)?;
        let key_id = serving.person_key(actor()?).await?;
        // An erasure holds the subject before it begins to destroy a key, so
        // the step is made here without one.
        let logged = Hash::from_bytes([9; 32]);
        in_executor(&serving.gateway.store, move |rows| {
            let destruction = ResidentPersonDestructionV1::LogEntry(logged);
            rows.begin_resident_person_key_destruction(key_id, destruction)
        })
        .await
        .ok_or("not begun")?;

        let (status, problem) = serving.create_preference_under("second").await?;
        assert_eq!(
            (status, problem["code"].as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("temporarily-unavailable")
            )
        );
        assert_eq!(serving.status_of(&uri).await?, StatusCode::GONE);
        assert_eq!(
            serving.row_state(key_id).await,
            Some(ResidentKeyStateV1::DestructionPending)
        );
        let revisions: i64 = rusqlite::Connection::open(&host.world.fixture.path)?.query_row(
            "SELECT COUNT(*) FROM gateway_revisions",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(revisions, 1);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

mod roots;

/// The counterfactual worker behind the repeat gate.
mod release;
mod worker;
