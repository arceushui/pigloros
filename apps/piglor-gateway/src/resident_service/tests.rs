//! The resident keys of a serving Gateway: its start, person keys, erasures
//! and the repeat after an older database.

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::num::NonZeroU64;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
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
    EntityId, ErasureInventoryPersistencePortV1 as _, ErasureReferenceV1, EventId, Hash,
    ResidentDestructionReasonV1, ResidentEndCauseV1, ResidentErasureClassV1,
    ResidentErasureIdentityV1, ResidentFileNoteV1, ResidentHolderV1, ResidentKeyAssignmentV1,
    ResidentKeyFilePortV1 as _, ResidentKeyRemovalErrorV1, ResidentKeyStateV1,
    ResidentKeyStoreErrorV1, ResidentKeyStorePortV1, ResidentNotedFileV1,
    ResidentPersonDestructionV1, ResidentPersonKeyRemovalV1, ResidentRoleV1, TimelineId, WallTime,
};
use pos_crypto::resident::key_file::{ResidentDeletionV1, ResidentKeyFileV1, ResidentLogEntryV1};
use pos_crypto::resident::keys::ResidentRecoveryPairV1;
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
use crate::resident_keys::{ResidentHostV1, ResidentStoppedCommandV1};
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
        ])?;
        {
            let mut host = world.host(&ErasureCoordinatorCompositionV1::closed())?;
            host.command_sender()?
                .create_owned_timeline("owned", actor()?)?;
        }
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

    /// Set up a backup to the second place.
    fn back_up(&self) -> TestResult {
        let table = fs::read_to_string("/proc/self/mountinfo")?;
        let source = table
            .lines()
            .rev()
            .filter_map(|line| line.split_once(" - "))
            .find(|(before, _)| before.split(' ').nth(4) == Some("/dev/shm"))
            .and_then(|(_, after)| after.split(' ').nth(1))
            .ok_or("no /dev/shm mount")?;
        let public_key = ResidentRecoveryPairV1::generate()?.public_key.to_text();
        self.command(&[
            "set-up-backup",
            &self.world.fixture.path,
            &public_key,
            &text(self.place.path())?,
            source,
            "/dev/shm",
        ])
    }

    fn command(&self, arguments: &[&str]) -> TestResult {
        let arguments: Vec<String> = arguments.iter().map(ToString::to_string).collect();
        let paths = self.paths();
        ResidentStoppedCommandV1::parse(&arguments)?.execute(
            &ResidentHostV1 {
                credential_directory: self.commands.path(),
                state_directory: self.state.path(),
                status_file: &paths.status_file,
                binding_note: &paths.binding_note,
            },
            WallTime::now(),
        )?;
        Ok(())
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
        let gateway = compose(host, &binding)?;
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
        // The next start logs the erasure, which destroyed no key.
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
    let mut request = Request::builder()
        .header("host", "localhost")
        .method(method)
        .uri(uri)
        .header(ACTOR_ENTITY_HEADER, actor()?.to_string());
    let body = match body {
        Some(body) => {
            request = request
                .header("content-type", "application/json")
                .header("idempotency-key", "erasure-1");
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

    /// Whether the erasure of `receipt` has its first receipt.
    async fn has_receipt(&self, receipt: &Value) -> TestResult<bool> {
        let id = receipt["request_id"].as_str().ok_or("no request id")?;
        let uri = format!("/v1/me/erasures/{id}");
        let (_, erasure) = call(&self.app, "GET", &uri, None).await?;
        Ok(matches!(
            erasure["state"].as_str(),
            Some("complete" | "partial-failure")
        ))
    }

    async fn receipted(&self, receipt: &Value) -> TestResult {
        eventually!("no first receipt", self.has_receipt(receipt).await?);
        Ok(())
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
        assert_ne!(serving.person_key(actor()?).await?, key_id);
        serving.stop().await
    };
    stopped?;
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

/// The counterfactual worker behind the repeat gate.
mod release;
mod worker;
