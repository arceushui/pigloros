//! The `OwnTracks`, local Fork provisioning, world-bodies provisioning,
//! erasure-admissions writing and Local erasure provisioning commands have no
//! owner-store form: on an installed store each refuses before writing a row.

use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use pos_core::{EntityId, EventStore};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_local_erasure_loader::deployment_trust::RELEASE_TRUST_CREDENTIAL_NAME;
use pos_local_erasure_loader::{
    LocalErasureLoadErrorV1, LocalErasureOpenErrorV1, WORLD_BODIES_CREDENTIAL_NAME,
};
use pos_runtime::ErasureCoordinatorCompositionV1;
use pos_store::{sqlite::SqliteStore, StoreConfig};

use crate::{
    erasure_admissions,
    local_erasure_provision::{
        provision_local_erasure_from_credentials, tests::PRINCIPAL, LocalErasureProvisionRequestV1,
        LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME,
    },
    local_erasure_signing_fixture::{
        credential_directory, Deployment, BUNDLE_ROOT, SIGNER_OWNER, SIGNER_SEED,
    },
    local_fork_service::{provision_local_fork_admission_authority, tests as fork_fixtures},
    local_principal::{provision_on_host, LocalPrincipalProvisionV1},
    mode_profile::{bind_test_store, GatewayModeProfileIdV1},
    owntracks,
    startup::{open_recovered_erasure_host, GatewayHostStoreV1},
    store_installation::{install_gateway_store_v1, OwnerStoreInstallationV1},
    world_bodies::provision_world_bodies_from_credentials,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const WORLD_BODIES: &str = "schema_version = 1\nbodies = [\"01ARZ3NDEKTSV4RRFFQ69G5FAV\"]\n";

const POLICY: &str = "schema_version = 1\nconsent_identity = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nconsent_revision = 1\npolicy_version = 1\nbinding_revision = 1\nwithdrawn = false\npurpose = \"local_pairing\"\nprecision = \"exact\"\nsource_time_bucket = \"minute\"\nvisibility = \"paired_devices_only\"\n";

/// A private directory with a mode-bound store that holds one Timeline.
struct Fixture {
    directory: tempfile::TempDir,
    timeline: String,
    /// The deployment trust state, which lives outside `directory`.
    deployment: Deployment,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let directory = private_directory()?;
        let timeline = populate(directory.path())?;
        Ok(Self {
            directory,
            timeline,
            deployment: Deployment::new(&[])?,
        })
    }

    /// A new fixture after `prepare`, when there is one.
    fn prepared(prepare: Option<Step>) -> TestResult<Self> {
        let fixture = Self::new()?;
        prepare.map_or(Ok(()), |step| step(&fixture))?;
        Ok(fixture)
    }

    /// A prepared fixture whose store is then installed.
    fn installed(prepare: Option<Step>) -> TestResult<Self> {
        let fixture = Self::prepared(prepare)?;
        fixture.install()?;
        Ok(fixture)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn database(&self) -> String {
        text(&self.file("gateway.db"))
    }

    fn install(&self) -> TestResult {
        for name in ["gateway.db", "gateway.db-wal", "gateway.db-shm"] {
            let path = self.file(name);
            if path.exists() {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            }
        }
        let signer = SigningKeyMaterial::from_seed(&[3; 32]);
        assert_eq!(
            install_gateway_store_v1(&self.database(), &signer)?,
            OwnerStoreInstallationV1::Installed
        );
        Ok(())
    }

    /// The whole schema, the two header versions and every table row of the
    /// store's main database.
    fn rows(&self) -> TestResult<Vec<String>> {
        let connection = rusqlite::Connection::open(self.database())?;
        let mut snapshot = schema_and_versions(&connection)?;
        snapshot.append(&mut every_table_row(&connection)?);
        Ok(snapshot)
    }

    /// Every other file of the fixture, all but the main database, whose rows
    /// are compared, and the credentials a command step writes itself; and
    /// every file of the deployment trust state.
    fn other_files(&self) -> TestResult<BTreeMap<PathBuf, Vec<u8>>> {
        let database =
            ["gateway.db", "gateway.db-wal", "gateway.db-shm"].map(|name| self.file(name));
        let credentials = self.file("credentials");
        let mut found = files(self.directory.path())?;
        found.retain(|path, _| !database.contains(path) && !path.starts_with(&credentials));
        let trust_state = self.deployment.state.parent().ok_or("no trust directory")?;
        found.append(&mut files(trust_state)?);
        Ok(found)
    }

    fn state(&self) -> TestResult<State> {
        Ok((self.rows()?, self.other_files()?))
    }

    fn pair(&self) -> TestResult {
        owntracks(&[
            "pair",
            &self.database(),
            &text(&self.file("owner.key")),
            "--consent-policy",
            &text(&self.file("consent.toml")),
            &self.timeline,
            &EntityId::new().to_string(),
        ])
    }

    fn status(&self) -> TestResult {
        owntracks(&["status", &self.database()])
    }

    fn rotate(&self) -> TestResult {
        let key = text(&self.file("owner.key"));
        owntracks(&["rotate", &self.database(), &key])
    }

    fn revoke(&self) -> TestResult {
        owntracks(&["revoke", &self.database()])
    }

    fn provision_fork_authority(&self) -> TestResult {
        let credentials = self.file("credentials");
        fs::create_dir(&credentials)?;
        write_key_credentials(&credentials)?;
        provision_local_fork_admission_authority(&self.database(), &credentials)?;
        Ok(())
    }

    fn provision_world_bodies(&self) -> TestResult {
        let credentials = self.file("credentials");
        fs::create_dir(&credentials)?;
        fs::set_permissions(&credentials, fs::Permissions::from_mode(0o700))?;
        write_credential(
            &credentials.join(WORLD_BODIES_CREDENTIAL_NAME),
            WORLD_BODIES.as_bytes(),
        )?;
        provision_world_bodies_from_credentials(&self.database(), &credentials)?;
        Ok(())
    }

    fn record_principal(&self) -> TestResult {
        let provision = LocalPrincipalProvisionV1::from_toml(PRINCIPAL)?;
        let mut host = open_recovered_erasure_host(
            StoreConfig::Sqlite {
                path: self.database(),
            },
            GatewayHostStoreV1::Standard,
            &ErasureCoordinatorCompositionV1::closed(),
        )?;
        provision_on_host(&mut host, &provision)?;
        Ok(())
    }

    fn provision_local_erasure(&self) -> TestResult {
        let credentials = credential_directory(
            &self.file("credentials"),
            &[
                (LOCAL_ERASURE_SIGNER_CREDENTIAL_NAME, SIGNER_SEED.as_slice()),
                (
                    RELEASE_TRUST_CREDENTIAL_NAME,
                    self.deployment.release.as_bytes(),
                ),
            ],
        )?;
        let request = self.erasure_request()?;
        provision_local_erasure_from_credentials(
            &request,
            &credentials,
            &self.deployment.state,
            &mut std::io::sink(),
        )?;
        Ok(())
    }

    fn erasure_request(&self) -> TestResult<LocalErasureProvisionRequestV1> {
        let arguments = [
            &self.database(),
            "--issued-by",
            BUNDLE_ROOT,
            "--signer-owner",
            SIGNER_OWNER,
            "--out",
            &text(&self.file("bundle.elb1")),
        ]
        .map(ToString::to_string);
        Ok(LocalErasureProvisionRequestV1::parse(&arguments)?)
    }

    fn close_admissions(&self) -> TestResult {
        admissions(&["close", &self.database()])
    }

    fn open_admissions(&self) -> TestResult {
        admissions(&["open", &self.database()])
    }
}

fn private_directory() -> TestResult<tempfile::TempDir> {
    let directory = tempfile::tempdir()?;
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
    Ok(directory)
}

/// Create the mode-bound store and the consent policy in `directory`, and
/// return the store's one Timeline.
fn populate(directory: &Path) -> TestResult<String> {
    let timeline = bound_store(&text(&directory.join("gateway.db")))?;
    fs::write(directory.join("consent.toml"), POLICY)?;
    Ok(timeline)
}

/// Create a mode-bound store at `path` and return its one Timeline.
fn bound_store(path: &str) -> TestResult<String> {
    let mut store = SqliteStore::open(path)?;
    bind_test_store(&mut store, GatewayModeProfileIdV1::Local)?;
    Ok(store.create_timeline("fixture")?.id().to_string())
}

/// The whole schema, then the two header versions.
fn schema_and_versions(connection: &rusqlite::Connection) -> TestResult<Vec<String>> {
    let mut snapshot = Vec::new();
    for (label, query) in [
        (
            "sqlite_master",
            "SELECT type, name, tbl_name, sql FROM sqlite_master",
        ),
        ("user_version", "PRAGMA user_version"),
        ("application_id", "PRAGMA application_id"),
    ] {
        snapshot.append(&mut query_rows(connection, label, query)?);
    }
    Ok(snapshot)
}

/// Every row of every table, table by table.
fn every_table_row(connection: &rusqlite::Connection) -> TestResult<Vec<String>> {
    let mut snapshot = Vec::new();
    for table in tables(connection)? {
        let query = format!("SELECT * FROM \"{table}\"");
        snapshot.append(&mut query_rows(connection, &table, &query)?);
    }
    Ok(snapshot)
}

fn tables(connection: &rusqlite::Connection) -> TestResult<Vec<String>> {
    let mut statement =
        connection.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")?;
    let tables = statement
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(tables)
}

/// The rows `query` returns, in a stable order.
fn query_rows(
    connection: &rusqlite::Connection,
    label: &str,
    query: &str,
) -> TestResult<Vec<String>> {
    let mut statement = connection.prepare(query)?;
    let columns = statement.column_count();
    let mut rows = statement
        .query_map([], |row| {
            (0..columns)
                .map(|column| row.get::<_, rusqlite::types::Value>(column))
                .collect::<Result<Vec<_>, _>>()
        })?
        .map(|row| row.map(|values| format!("{label}: {values:?}")))
        .collect::<Result<Vec<_>, _>>()?;
    rows.sort_unstable();
    Ok(rows)
}

/// Write the two key credentials; provisioning takes no classifier profile.
fn write_key_credentials(directory: &Path) -> TestResult {
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    for (name, bytes) in fork_fixtures::managed_credentials_for_test()?
        .into_iter()
        .take(2)
    {
        write_credential(&directory.join(name), &bytes)?;
    }
    Ok(())
}

fn write_credential(path: &Path, bytes: &[u8]) -> TestResult {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o400))?;
    Ok(())
}

fn owntracks(arguments: &[&str]) -> TestResult {
    let arguments: Vec<String> = arguments.iter().map(ToString::to_string).collect();
    owntracks::execute(&arguments)?;
    Ok(())
}

fn admissions(arguments: &[&str]) -> TestResult {
    let arguments: Vec<String> = arguments.iter().map(ToString::to_string).collect();
    erasure_admissions::execute(&arguments)?;
    Ok(())
}

fn text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

type Step = fn(&Fixture) -> TestResult;

/// A store's rows and the other files beside it.
type State = (Vec<String>, BTreeMap<PathBuf, Vec<u8>>);

/// What a command does to the rows of an ordinary store.
#[derive(Clone, Copy, PartialEq)]
enum Effect {
    Writes,
    Reads,
}

/// Every file under `directory`, with its bytes.
fn files(directory: &Path) -> TestResult<BTreeMap<PathBuf, Vec<u8>>> {
    let mut found = BTreeMap::new();
    for path in entries(directory)? {
        collect(path, &mut found)?;
    }
    Ok(found)
}

fn entries(directory: &Path) -> TestResult<Vec<PathBuf>> {
    let entries = fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(entries)
}

fn collect(path: PathBuf, found: &mut BTreeMap<PathBuf, Vec<u8>>) -> TestResult {
    if path.is_dir() {
        found.extend(files(&path)?);
    } else {
        let bytes = fs::read(&path)?;
        found.insert(path, bytes);
    }
    Ok(())
}

/// Show that `command` succeeds on an ordinary store after `prepare` with its
/// `effect`, and on an installed one refuses with `refusal` and changes no row
/// and no file. Returns the installed fixture and its refusal.
fn refused_once_installed(
    prepare: Option<Step>,
    (command, effect): (Step, Effect),
    refusal: &str,
) -> TestResult<(Fixture, Box<dyn std::error::Error>)> {
    succeeds_on_an_ordinary_store(prepare, command, effect)?;
    let installed = Fixture::installed(prepare)?;
    let error = refused_without_writing(&installed, command)?;
    assert!(error.to_string().contains(refusal), "{error}");
    Ok((installed, error))
}

fn succeeds_on_an_ordinary_store(
    prepare: Option<Step>,
    command: Step,
    effect: Effect,
) -> TestResult {
    let ordinary = Fixture::prepared(prepare)?;
    let before = ordinary.rows()?;
    command(&ordinary)?;
    assert_eq!(ordinary.rows()? != before, effect == Effect::Writes);
    Ok(())
}

fn refused_without_writing(
    installed: &Fixture,
    command: Step,
) -> TestResult<Box<dyn std::error::Error>> {
    let before = installed.state()?;
    let error = command(installed)
        .err()
        .ok_or("the installed store accepted the command")?;
    assert_eq!(installed.state()?, before);
    Ok(error)
}

const ENROLLMENT_REFUSAL: &str = "OwnTracks enrollment state is unavailable";

#[test]
fn owntracks_pair_refuses_an_installed_store_before_writing() -> TestResult {
    let pair = (Fixture::pair as Step, Effect::Writes);
    let (installed, _) = refused_once_installed(None, pair, ENROLLMENT_REFUSAL)?;
    assert!(!installed.file("owner.key").exists());
    Ok(())
}

#[test]
fn owntracks_status_refuses_an_installed_store_without_writing() -> TestResult {
    let status = (Fixture::status as Step, Effect::Reads);
    refused_once_installed(Some(Fixture::pair), status, ENROLLMENT_REFUSAL)?;
    Ok(())
}

#[test]
fn owntracks_rotate_refuses_an_installed_store_before_writing() -> TestResult {
    let rotate = (Fixture::rotate as Step, Effect::Writes);
    refused_once_installed(Some(Fixture::pair), rotate, ENROLLMENT_REFUSAL)?;
    Ok(())
}

#[test]
fn owntracks_revoke_refuses_an_installed_store_before_writing() -> TestResult {
    let revoke = (Fixture::revoke as Step, Effect::Writes);
    refused_once_installed(Some(Fixture::pair), revoke, ENROLLMENT_REFUSAL)?;
    Ok(())
}

#[test]
fn local_fork_provisioning_refuses_an_installed_store_before_writing() -> TestResult {
    let provision = (Fixture::provision_fork_authority as Step, Effect::Writes);
    refused_once_installed(None, provision, "protected namespace")?;
    Ok(())
}

/// The command's error keeps no cause of a failed store open, so the typed
/// variant is pinned and the open's own refusal is shown beside it.
#[test]
fn world_bodies_provisioning_refuses_an_installed_store_before_writing() -> TestResult {
    let provision = (Fixture::provision_world_bodies as Step, Effect::Writes);
    let (installed, error) =
        refused_once_installed(None, provision, "the local erasure store cannot be read")?;
    let refusal = error
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref)
        .and_then(|inner| inner.downcast_ref::<LocalErasureOpenErrorV1>());
    assert_eq!(
        refusal,
        Some(&LocalErasureOpenErrorV1::Load(
            LocalErasureLoadErrorV1::StoreUnavailable
        ))
    );
    let open = SqliteStore::open(&installed.database())
        .err()
        .ok_or("the installed store opened")?;
    assert!(open.to_string().contains("protected namespace"), "{open}");
    Ok(())
}

const ADMISSIONS_REFUSAL: &str = "erasure admissions record is unavailable";

#[test]
fn erasure_admissions_close_refuses_an_installed_store_before_writing() -> TestResult {
    let close = (Fixture::close_admissions as Step, Effect::Writes);
    refused_once_installed(None, close, ADMISSIONS_REFUSAL)?;
    Ok(())
}

#[test]
fn erasure_admissions_open_refuses_an_installed_store_before_writing() -> TestResult {
    let open = (Fixture::open_admissions as Step, Effect::Writes);
    refused_once_installed(Some(Fixture::close_admissions), open, ADMISSIONS_REFUSAL)?;
    Ok(())
}

#[test]
fn local_erasure_provisioning_refuses_an_installed_store_before_writing() -> TestResult {
    let provision = (Fixture::provision_local_erasure as Step, Effect::Writes);
    let (installed, _) = refused_once_installed(
        Some(Fixture::record_principal),
        provision,
        "protected namespace",
    )?;
    assert!(!installed.file("bundle.elb1").exists());
    Ok(())
}
