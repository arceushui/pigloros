//! `provision-local-principal` on a host with resident keys: the consent
//! grants of one run, a run that stopped, and every refusal.

use pos_core::{
    ErasureContainmentGateV1, ErasureErrorV1, ErasureLifecycleV1, EventStore as _,
    LocalErasureRejectionV1, ResidentKeyAssignmentV1, SeqRange, TimelineEventEnvelopeV1,
    EVENT_TYPE_CONSENT_GRANTED_V1,
};
use pos_crypto::consent_grant::{
    consent_purpose_plaintext, ConsentGrantPayloadV1, ConsentPurposeCiphertextV1,
};
use pos_crypto::person_record::PersonKeyV1;
use pos_crypto::subject_key::SubjectKeyUseV1;
use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
use pos_local_erasure_loader::{
    LocalErasureTrustSourceV1, GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME,
};
use pos_store::StoreConfig;

use super::*;
use crate::local_erasure_provision::tests::Fixture;
use crate::local_principal::consents::{provision_from, ProvisionOutcomeV1};
use crate::local_principal::owner_seed::{recorded_consented_chains, seed_gateway_grants};
use crate::local_principal::{
    LocalPrincipalErrorV1, LocalPrincipalProvisionV1, LOCAL_PRINCIPAL_CREDENTIAL_NAME,
};
use crate::mode_profile::{test_attach_host, GatewayModeStoreLockV1};
use crate::resident_service::ResidentSourceV1;
use crate::startup::{open_recovered_erasure_host, GatewayHostStoreV1};

/// The seed of the Gateway's signing key.
const SEED: [u8; 32] = [0x31; 32];
const SIGNER: (&str, &[u8]) = (GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME, &SEED);
const FILE_KEY: (&str, &[u8]) = (CREDENTIAL, &KEY);

/// The Principal and its root operations.
const PRINCIPAL: &str = "principal_id = \"01JC0GATEWAYQ0CA1PR1NC1PA1\"\n\
    trust_domain = \"local\"\n\
    actor_entity_ids = [\"01JC0GATEWAYQ0CA1ACT0R0000\"]\n\
    operations = [\"session.read\", \"consent.revoke\", \"erasure.request\", \"erasure.read\", \
    \"export.read\", \"export.member.read\", \"preference.create\", \"preference.read\", \
    \"option-spec.create\", \"timeline.create\", \"export.create\", \"timeline.events.read\"]\n";
const PARTIES: &str = "[consent]\n\
    subject_entity_id = \"01JC0GATEWAYQ0CA1ACT0R0000\"\n\
    grantee_entity_id = \"01JC0GATEWAYQ0CA1ACT0R0000\"\n";
const WRITING: &str = "[[consent.grants]]\npurpose = \"operation\"\n\
    data_categories = [\"timeline\", \"export\"]\nexport_permitted = true\n";
const WRITING_WITHOUT_EXPORT: &str = "[[consent.grants]]\npurpose = \"operation\"\n\
    data_categories = [\"timeline\", \"export\"]\nexport_permitted = false\n";
const READING: &str = "[[consent.grants]]\npurpose = \"read\"\n\
    data_categories = [\"timeline.events\"]\nexport_permitted = false\n";
const BOTH: [&str; 2] = [WRITING, READING];

/// The purposes of [`BOTH`], in its order.
const PURPOSES: [&str; 2] = ["operation", "read"];

/// A trigger condition: how many grants the store holds.
const GRANTS_HELD: &str = "(SELECT COUNT(*) FROM events WHERE event_type = 'consent.granted.v1')";

/// What one run of the command answered.
type Run = Result<ProvisionOutcomeV1, String>;

fn document(consents: &[&str]) -> String {
    format!("{PRINCIPAL}{PARTIES}{}", consents.concat())
}

fn resident_paths(directory: &Path) -> ResidentPathsV1 {
    ResidentPathsV1 {
        state_directory: directory.to_path_buf(),
        status_file: directory.join("status"),
        binding_note: directory.join("note"),
    }
}

/// One run of the command on the store of `fixture`, with `credentials` in a
/// unit directory of its own.
fn command(
    fixture: &Fixture,
    trust_state: &Path,
    paths: ResidentPathsV1,
    credentials: &[(&str, &[u8])],
) -> TestResult<Run> {
    static RUNS: AtomicU64 = AtomicU64::new(0);
    let name = format!("command-{}", RUNS.fetch_add(1, Ordering::Relaxed));
    let directory = fixture.credentials(&name, credentials)?;
    let trust = LocalErasureTrustSourceV1 {
        credential_directory: Some(directory.clone()),
        trust_state: trust_state.to_path_buf(),
    };
    let keys = ResidentSourceV1 {
        paths,
        database: fixture.path.clone().into(),
        credential_directory: directory,
        second_place: None,
        bundle_expiry: 0,
        place: ResidentPlaceRunnerV1::default(),
    };
    Ok(provision_from(&fixture.path, &trust, &keys).map_err(|error| error.to_string()))
}

/// A run on a host without a key file or Local erasure.
fn keyless(fixture: &Fixture, document: &str) -> TestResult<Run> {
    let state = private(None)?;
    command(
        fixture,
        &fixture.directory.path().join("absent-trust.db"),
        resident_paths(state.path()),
        &[(LOCAL_PRINCIPAL_CREDENTIAL_NAME, document.as_bytes())],
    )
}

/// A store whose Principal the command has recorded, with the consents of
/// [`BOTH`] still to be recorded.
fn waiting() -> TestResult<Fixture> {
    let fixture = Fixture::in_mode(false, GatewayModeProfileIdV1::Local)?;
    assert_eq!(
        keyless(&fixture, &document(&BOTH))?,
        Ok(ProvisionOutcomeV1::ConsentsWaiting)
    );
    Ok(fixture)
}

/// [`waiting`], with Local erasure provisioned and resident keys switched on.
fn keyed() -> TestResult<Host> {
    let host = Host::over(World::over(waiting()?)?)?;
    host.command(&["switch-on", &host.world.fixture.path])?;
    Ok(host)
}

/// A run on `host` of `document`, with the trust credentials and `extra`.
fn run_with(host: &Host, document: &str, extra: &[(&str, &[u8])]) -> TestResult<Run> {
    let world = &host.world;
    let mut credentials = vec![(LOCAL_PRINCIPAL_CREDENTIAL_NAME, document.as_bytes())];
    credentials.extend(world.trust_credentials());
    credentials.extend_from_slice(extra);
    command(
        &world.fixture,
        world.trust_state(),
        host.paths(),
        &credentials,
    )
}

/// A run on `host` as the unit makes it once keys are on.
fn run(host: &Host) -> TestResult<Run> {
    run_with(host, &document(&BOTH), &[FILE_KEY, SIGNER])
}

fn refused<T: std::fmt::Display>(why: &T) -> Run {
    Err(why.to_string())
}

fn conflict() -> Run {
    refused(&LocalPrincipalErrorV1::Conflict)
}

/// The refusal of `run`.
fn refusal(run: Run) -> TestResult<String> {
    run.err().ok_or_else(|| "the run was not refused".into())
}

/// Every row that the command may write.
fn written(database: &str) -> TestResult<Vec<String>> {
    let connection = rusqlite::Connection::open(database)?;
    let mut rows = Vec::new();
    for table in [
        "events",
        "timelines",
        "key_registry",
        "authority_state",
        "resident_records",
    ] {
        let mut statement = connection.prepare(&format!("SELECT * FROM {table} ORDER BY 1, 2"))?;
        let columns = statement.column_count();
        let read = statement.query_map([], |row| {
            (0..columns)
                .map(|column| row.get_ref(column).map(|value| format!("{value:?}")))
                .collect::<Result<Vec<_>, _>>()
                .map(|values| values.join(","))
        })?;
        for row in read {
            rows.push(format!("{table}:{}", row?));
        }
    }
    Ok(rows)
}

/// The payloads of the stored grants, in order.
fn grants(database: &str) -> TestResult<Vec<Vec<u8>>> {
    let connection = rusqlite::Connection::open(database)?;
    let mut statement =
        connection.prepare("SELECT payload FROM events WHERE event_type = ?1 ORDER BY seq")?;
    let rows = statement.query_map([EVENT_TYPE_CONSENT_GRANTED_V1], |row| row.get(0))?;
    let payloads = rows.collect::<Result<Vec<Vec<u8>>, _>>()?;
    Ok(payloads)
}

fn consent_chains(database: &str) -> TestResult<usize> {
    let store = SqliteStore::open(database)?;
    let chains = recorded_consented_chains(&store)?;
    Ok(chains)
}

/// Every stored grant's purpose opens to the document's one with the person key
/// that the host holds, and isn't in clear.
fn assert_purposes_sealed(host: &Host) -> TestResult {
    let mut store = host.store()?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    let events = store.read(local_principal_consent_timeline(), SeqRange::all())?;
    assert_eq!(events.len(), PURPOSES.len());
    let rows = store.resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)?;
    let file = host.key_file()?;
    for (event, purpose) in events.iter().zip(PURPOSES) {
        let grant = ConsentGrantPayloadV1::from_bytes(event.payload.as_slice())?;
        let ConsentPurposeCiphertextV1::Person(sealed) = grant.encrypted_purpose() else {
            return Err("a purpose that isn't under a person key".into());
        };
        let (person, epoch) = (sealed.subject_id(), sealed.epoch());
        let assigned = ResidentKeyAssignmentV1::PersonData { person, epoch };
        let key_id = rows
            .iter()
            .find(|row| row.assignment == assigned)
            .ok_or("no row of the person key")?
            .key_id;
        let entry = file
            .shared
            .keys
            .iter()
            .find(|entry| entry.key.id() == key_id)
            .ok_or("the key file lacks the person key")?;
        let opened = sealed.decrypt(
            PersonKeyV1 {
                key: &entry.key,
                person,
                epoch,
            },
            SubjectKeyUseV1::Bootstrap,
            TimelineEventEnvelopeV1::from_committed_event(event)?.input(),
            &grant.public_header(),
            "purpose",
        )?;
        let plaintext = consent_purpose_plaintext(purpose)?;
        assert_eq!(opened.as_slice(), plaintext.as_slice());
        assert!(!shows(event.payload.as_slice(), &plaintext));
    }
    Ok(())
}

/// Stop `run` at the first row of `table` that meets `condition`.
fn stopped_at(
    database: &str,
    (table, condition): (&str, &str),
    run: impl FnOnce() -> TestResult<Run>,
) -> TestResult {
    let connection = rusqlite::Connection::open(database)?;
    connection.execute_batch(&format!(
        "CREATE TRIGGER stop BEFORE INSERT ON {table} WHEN {condition} \
         BEGIN SELECT RAISE(ABORT, 'stopped'); END;"
    ))?;
    assert!(run()?.is_err(), "{table} {condition}");
    connection.execute_batch("DROP TRIGGER stop")?;
    Ok(())
}

/// Stop a run on the keyed `host` at the first row of `table` that meets
/// `condition`.
fn stopped(host: &Host, table: &str, condition: &str) -> TestResult {
    stopped_at(&host.world.fixture.path, (table, condition), || run(host))
}

/// Stop serving, and wait until the key file is free again.
async fn stop(host: &Host, serving: Serving) -> TestResult {
    serving.stop().await?;
    freed(host).await
}

/// Wait until nothing holds the key file.
async fn freed(host: &Host) -> TestResult {
    let state = host.state.path();
    let config = || key_config(state.to_path_buf(), Vec::new(), None);
    eventually!(
        "the key file stayed held",
        ResidentKeyHolder::open(config(), Zeroizing::new(KEY)).is_ok()
    );
    Ok(())
}

/// `serving` with nothing that drives its erasure requests, so that they stay
/// open.
async fn undriven(serving: Serving) -> Serving {
    let Serving {
        gateway,
        driver,
        app,
    } = serving;
    driver.stop().await;
    Serving {
        driver: LocalErasureDriverTaskV1::spawn(&gateway, LocalErasureStartV1::default()),
        gateway,
        app,
    }
}

/// Reject the one erasure request that `host` holds, as its driver does one
/// that no longer verifies.
fn reject_the_request(host: &Host) -> TestResult {
    let digest: [u8; 32] = rusqlite::Connection::open(&host.world.fixture.path)?.query_row(
        "SELECT request_digest FROM erasure_records",
        [],
        |row| row.get(0),
    )?;
    let request = ErasureReferenceV1::from_digest(digest);
    let rejection = LocalErasureRejectionV1 {
        request,
        error: ErasureErrorV1::Unauthorized,
    };
    let provenance = host
        .store()?
        .retain_erasure_object(&rejection.to_canonical_cbor()?, 1024)?;
    let credentials = host.credentials(&[])?;
    let erasure = LocalErasureServeV1::for_serve(Some(host.world.inputs(&credentials)))?;
    let mut opened = host.world.host(erasure.composition())?;
    let state = opened
        .command_sender()?
        .reject_erasure_request(request, provenance)?;
    assert_eq!(state.lifecycle(), ErasureLifecycleV1::Rejected);
    Ok(())
}

/// The epoch of `person`'s active person key.
fn person_epoch(host: &Host, person: EntityId) -> TestResult<Option<u64>> {
    let rows = host
        .store()?
        .resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)?;
    Ok(rows.iter().find_map(|row| match row.assignment {
        ResidentKeyAssignmentV1::PersonData { person: of, epoch } if of == person => Some(epoch),
        _ => None,
    }))
}

/// Once keys are on, one run records every consent of the document, with its
/// purpose under the subject's person key, and another changes nothing.
#[test]
fn one_run_after_switch_on_records_every_consent() -> TestResult {
    let host = keyed()?;
    let database = host.world.fixture.path.clone();
    assert!(grants(&database)?.is_empty());
    assert_eq!(consent_chains(&database)?, 0);

    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    assert_eq!(grants(&database)?.len(), 2);
    assert_eq!(consent_chains(&database)?, 2);
    assert_purposes_sealed(&host)?;
    assert_eq!(person_epoch(&host, actor()?)?, Some(1));

    let rows = written(&database)?;
    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    assert_eq!(written(&database)?, rows);
    Ok(())
}

/// On a host that also has Local erasure and Fork admission, the Session
/// lists the recorded consents, and what they govern works, a Subject Export
/// included.
#[tokio::test]
async fn an_export_and_a_governed_operation_work_beside_fork_admission() -> TestResult {
    let host = keyed()?;
    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    provision_current_peer_for_test(&host.world.fixture.path)?;
    let managed = managed_credentials_for_test()?;
    let fork = managed
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .collect::<Vec<_>>();
    let credentials = host.credentials(&fork)?;
    let runtime = host.other.path().join("run");
    fs::create_dir_all(&runtime)?;
    fs::set_permissions(&runtime, Permissions::from_mode(0o750))?;
    let socket = runtime.join("fork-admission.sock");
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
        eventually!(
            "the socket stayed closed",
            request(&socket, &bind_payload(6), false)?.starts_with(&BIND_OK)
        );

        let (_, session) = call(&serving.app, "GET", "/v1/session", None).await?;
        assert_eq!(session["consents"].as_array().map(Vec::len), Some(2));
        let body = Some(json!({"name": "governed"}));
        let (status, _) = call(&serving.app, "POST", "/v1/timelines", body).await?;
        assert_eq!(status, StatusCode::CREATED);
        let export = json!({
            "schema_version": 1,
            "include": ["events"],
            "external_copy_acknowledged": true,
        });
        let (status, receipt) = call(&serving.app, "POST", "/v1/me/exports", Some(export)).await?;
        assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
        let id = receipt["request_id"].as_str().ok_or("no export id")?;
        let uri = format!("/v1/me/exports/{id}");
        let (_, page) = call(&serving.app, "GET", &uri, None).await?;
        assert_eq!(page["state"], "exported", "{page}");

        listener.stop().await?;
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// Without a key file no consent grant is recorded and every run says so
/// again. The Gateway refuses what a consent governs, and the Preference and
/// `OptionSpec` creates, and serves the rest.
#[tokio::test]
async fn without_a_key_file_no_consent_is_recorded() -> TestResult {
    let fixture = waiting()?;
    let rows = written(&fixture.path)?;
    assert_eq!(
        keyless(&fixture, &document(&BOTH))?,
        Ok(ProvisionOutcomeV1::ConsentsWaiting)
    );
    assert_eq!(written(&fixture.path)?, rows);

    let host = open_recovered_erasure_host(
        StoreConfig::Sqlite {
            path: fixture.path.clone(),
        },
        GatewayHostStoreV1::Standard,
        &ErasureCoordinatorCompositionV1::closed(),
    )?;
    let binding = test_binding(GatewayModeProfileIdV1::Local, []);
    {
        let gateway = local_gateway(
            test_attach_host(host, &binding),
            None,
            &binding,
            crate::PositiveRegistrationV1::Refused,
        )?;
        let app = router(state_of(&gateway));
        let preference = json!({
            "schema_version": 1,
            "weights": [{"dimension": "quokka", "weight_micro": 5}],
        });
        let options = json!({
            "schema_version": 1,
            "options": [
                {"key": "quokka", "label": "Quokka", "tags": []},
                {"key": "wombat", "label": "Wombat", "tags": []},
            ],
        });
        for (uri, body) in [
            ("/v1/preferences", preference),
            ("/v1/option-specs", options),
        ] {
            let (status, problem) = call(&app, "POST", uri, Some(body)).await?;
            assert_eq!(status, StatusCode::CONFLICT, "{problem}");
        }
        let body = Some(json!({"name": "governed"}));
        let (status, _) = call(&app, "POST", "/v1/timelines", body).await?;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, session) = call(&app, "GET", "/v1/session", None).await?;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(session["consents"].as_array().map(Vec::len), Some(0));
        drop(app);
        gateway.shutdown().await?;
        drop(gateway);
    }

    assert!(grants(&fixture.path)?.is_empty());
    let revisions: i64 = rusqlite::Connection::open(&fixture.path)?.query_row(
        "SELECT COUNT(*) FROM gateway_revisions",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(revisions, 0);
    Ok(())
}

/// A run that stopped before the consents waited is finished by the next one,
/// and a document without consents takes one run.
#[test]
fn a_first_run_that_stopped_is_finished_by_the_next() -> TestResult {
    let fixture = Fixture::in_mode(false, GatewayModeProfileIdV1::Local)?;
    let both = || keyless(&fixture, &document(&BOTH));
    stopped_at(&fixture.path, ("timelines", "1"), both)?;
    stopped_at(&fixture.path, ("authority_state", "1"), both)?;
    assert_eq!(both()?, Ok(ProvisionOutcomeV1::ConsentsWaiting));

    let plain = Fixture::in_mode(false, GatewayModeProfileIdV1::Local)?;
    assert_eq!(keyless(&plain, PRINCIPAL)?, Ok(ProvisionOutcomeV1::Done));
    Ok(())
}

/// A run with keys on that stops before its first grant leaves no grant, and
/// the signer that it registered stays the only one.
fn stop_before_the_first_grant(host: &Host) -> TestResult {
    let database = &host.world.fixture.path;
    // In the start's plan, before the signer's registration and at the
    // assignment of the person key.
    stopped(host, "resident_records", "1")?;
    stopped(host, "key_registry", "1")?;
    stopped(host, "resident_records", "NEW.kind = 0")?;
    assert!(grants(database)?.is_empty());

    let rows = written(database)?;
    let other: (&str, &[u8]) = (GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME, &[0x32; 32]);
    let why = refusal(run_with(host, &document(&BOTH), &[FILE_KEY, other])?)?;
    assert!(why.contains("registered signer"), "{why}");
    assert_eq!(written(database)?, rows);
    Ok(())
}

/// Every run that stopped is finished by another one, with one grant for each
/// consent.
#[test]
fn a_run_that_stopped_is_finished_by_the_next() -> TestResult {
    let host = keyed()?;
    let database = host.world.fixture.path.clone();
    stop_before_the_first_grant(&host)?;

    // The person key is assigned, and the first grant fails.
    stopped(&host, "events", "NEW.event_type = 'consent.granted.v1'")?;
    // As a crash between the assignment and the mark would leave the key file.
    let key = host
        .store()?
        .resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)?
        .first()
        .ok_or("no person key")?
        .key_id;
    let mut file = host.key_file()?;
    file.host.handed_out.retain(|other| *other != key);
    fs::write(host.key_file_path(), file.seal(&KEY)?)?;

    let second = format!("NEW.event_type = 'consent.granted.v1' AND {GRANTS_HELD} = 1");
    stopped(&host, "events", &second)?;
    assert_eq!(grants(&database)?.len(), 1);
    assert!(host.key_file()?.host.handed_out.contains(&key));
    let rows = written(&database)?;
    let reordered = document(&[READING, WRITING]);
    assert_eq!(
        run_with(&host, &reordered, &[FILE_KEY, SIGNER])?,
        conflict()
    );
    assert_eq!(written(&database)?, rows);

    // Both grants are recorded, and no consent-bound grant is committed.
    stopped(&host, "authority_state", &format!("{GRANTS_HELD} = 2"))?;
    assert_eq!(grants(&database)?.len(), 2);
    assert_eq!(consent_chains(&database)?, 0);

    // One consent-bound grant is committed. Only the commits are left, so the
    // run needs no signer.
    let commit = || run_with(&host, &document(&BOTH), &[FILE_KEY]);
    let connection = rusqlite::Connection::open(&database)?;
    connection.execute_batch(
        "CREATE TABLE commits (n INTEGER);
         CREATE TRIGGER stop BEFORE INSERT ON authority_state BEGIN
             INSERT INTO commits VALUES (1);
             SELECT RAISE(ABORT, 'stopped') WHERE (SELECT COUNT(*) FROM commits) > 1;
         END;",
    )?;
    assert!(commit()?.is_err());
    assert_eq!(consent_chains(&database)?, 1);
    connection.execute_batch("DROP TRIGGER stop")?;

    assert_eq!(commit()?, Ok(ProvisionOutcomeV1::Done));
    assert_eq!(consent_chains(&database)?, 2);
    assert_eq!(grants(&database)?.len(), 2);
    assert_purposes_sealed(&host)?;
    Ok(())
}

/// A store failure names the step of the run that it stopped.
#[test]
fn a_store_failure_names_its_step() -> TestResult {
    let host = keyed()?;
    let connection = rusqlite::Connection::open(&host.world.fixture.path)?;
    let why_at = |condition: &str| -> TestResult<String> {
        connection.execute_batch(&format!(
            "CREATE TRIGGER stop BEFORE INSERT ON {condition} \
             BEGIN SELECT RAISE(ABORT, 'stopped'); END;"
        ))?;
        let why = refusal(run(&host)?)?;
        connection.execute_batch("DROP TRIGGER stop")?;
        Ok(why)
    };
    let why = why_at("events WHEN NEW.event_type = 'consent.granted.v1'")?;
    assert!(why.starts_with("appending a consent grant: "), "{why}");
    let why = why_at(&format!("authority_state WHEN {GRANTS_HELD} = 2"))?;
    let unavailable = LocalPrincipalErrorV1::Unavailable;
    assert_eq!(why, format!("committing the consent grants: {unavailable}"));
    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    Ok(())
}

/// Another document is refused before and after the grants, and nothing is
/// written.
#[test]
fn another_document_is_refused_and_writes_nothing() -> TestResult {
    let host = keyed()?;
    let database = host.world.fixture.path.clone();
    let others = [
        document(&[READING, WRITING]),
        document(&[WRITING_WITHOUT_EXPORT, READING]),
        document(&[WRITING]),
        PRINCIPAL.to_owned(),
    ];
    for recorded in [false, true] {
        if recorded {
            assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
        }
        let rows = written(&database)?;
        let sealed = fs::read(host.key_file_path())?;
        for other in &others {
            assert_eq!(run_with(&host, other, &[FILE_KEY, SIGNER])?, conflict());
        }
        assert_eq!(written(&database)?, rows);
        assert_eq!(fs::read(host.key_file_path())?, sealed);
    }
    Ok(())
}

/// Grants that aren't the document's first ones are refused, and grants
/// without the keys that they were made with can't be finished.
#[test]
fn stored_grants_have_to_be_the_documents_first_ones() -> TestResult {
    let more = format!(
        "{}{PARTIES}{WRITING}{READING}\
         [[consent.grants]]\npurpose = \"action\"\n\
         data_categories = [\"world.action.v1\"]\nexport_permitted = false\n",
        PRINCIPAL.replace(
            "\"session.read\"",
            "\"session.read\", \"world.action.v1.submit\""
        ),
    );
    for seeded in [more, document(&[WRITING_WITHOUT_EXPORT, READING])] {
        let fixture = waiting()?;
        seed_gateway_grants(
            &fixture.path,
            &LocalPrincipalProvisionV1::from_toml(&seeded)?,
        )?;
        let rows = written(&fixture.path)?;
        assert_eq!(keyless(&fixture, &document(&BOTH))?, conflict());
        assert_eq!(written(&fixture.path)?, rows);
    }

    let fixture = waiting()?;
    let first = LocalPrincipalProvisionV1::from_toml(&document(&[WRITING]))?;
    seed_gateway_grants(&fixture.path, &first)?;
    let rows = written(&fixture.path)?;
    let why = refusal(keyless(&fixture, &document(&BOTH))?)?;
    assert!(why.contains("no resident key file"), "{why}");
    assert_eq!(written(&fixture.path)?, rows);
    Ok(())
}

/// A missing or wrong signer credential, a held key file and a key file whose
/// credential is missing are refused, and nothing is written.
#[test]
fn a_run_without_its_credentials_or_its_key_file_writes_nothing() -> TestResult {
    let host = keyed()?;
    let database = host.world.fixture.path.clone();
    let rows = written(&database)?;
    let sealed = fs::read(host.key_file_path())?;
    let both = document(&BOTH);
    let short: (&str, &[u8]) = (GATEWAY_REVOCATION_SIGNER_CREDENTIAL_NAME, &[0x31; 31]);
    for (extra, part) in [
        (
            vec![FILE_KEY],
            "no credential for the Gateway's signing key",
        ),
        (vec![FILE_KEY, short], "32-byte seed"),
    ] {
        let why = refusal(run_with(&host, &both, &extra)?)?;
        assert!(why.contains(part), "{why}");
    }
    assert_eq!(
        run_with(&host, &both, &[SIGNER])?,
        refused(&ResidentServeErrorV1::NoCredential)
    );
    {
        let config = key_config(host.state.path().to_path_buf(), Vec::new(), None);
        let _held = ResidentKeyHolder::open(config, Zeroizing::new(KEY))?;
        let why = refusal(run(&host)?)?;
        assert!(why.contains("stop the Gateway"), "{why}");
    }
    assert_eq!(written(&database)?, rows);
    assert_eq!(fs::read(host.key_file_path())?, sealed);

    // A key file that can't be read is refused as a start refuses it.
    fs::write(host.key_file_path(), b"not a key file")?;
    assert_eq!(
        run(&host)?,
        refused(&ResidentServeErrorV1::Refused(
            ResidentStartRefusalV1::KeyFileLostOrOld
        ))
    );
    assert_eq!(written(&database)?, rows);
    Ok(())
}

/// A noted key file that is gone, and a log that ends a permission, are
/// refused as a start refuses them.
#[test]
fn a_run_is_refused_where_a_start_would_be() -> TestResult {
    let host = keyed()?;
    let database = host.world.fixture.path.clone();
    let rows = written(&database)?;
    let sealed = fs::read(host.key_file_path())?;
    host.log(ResidentDeletionV1::PermissionEnded {
        room: actor()?,
        person: other_actor()?,
        key_id: None,
        grant_timeline: TimelineId::from_ulid(Ulid::from_bytes([3; 16])),
        grant_event: EventId::from_ulid(Ulid::from_bytes([4; 16])),
        grant_digest: Hash::from_bytes([5; 32]),
        cause: ResidentEndCauseV1::Revoked,
    })?;
    assert_eq!(run(&host)?, refused(&ResidentServeErrorV1::PermissionEnded));
    assert_eq!(written(&database)?, rows);

    fs::write(host.key_file_path(), &sealed)?;
    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    fs::remove_file(host.key_file_path())?;
    let rows = written(&database)?;
    assert_eq!(
        run(&host)?,
        refused(&ResidentServeErrorV1::Refused(
            ResidentStartRefusalV1::KeyFileLostOrOld
        ))
    );
    assert_eq!(written(&database)?, rows);
    Ok(())
}

/// A key file beside a store that has no erasure identity is refused.
#[test]
fn a_key_file_without_local_erasure_is_refused() -> TestResult {
    let fixture = waiting()?;
    let rows = written(&fixture.path)?;
    let state = private(None)?;
    fs::write(state.path().join("resident-keys.v1"), b"a key file")?;
    let both = document(&BOTH);
    let answer = command(
        &fixture,
        &fixture.directory.path().join("absent-trust.db"),
        resident_paths(state.path()),
        &[
            (LOCAL_PRINCIPAL_CREDENTIAL_NAME, both.as_bytes()),
            FILE_KEY,
            SIGNER,
        ],
    )?;
    let why = refusal(answer)?;
    assert!(why.contains("run provision-local-erasure again"), "{why}");
    assert_eq!(written(&fixture.path)?, rows);
    Ok(())
}

/// A run that can't read its document or open its store does nothing.
#[test]
fn a_run_that_cannot_open_its_inputs_is_refused() -> TestResult {
    let host = keyed()?;
    let database = host.world.fixture.path.clone();
    let rows = written(&database)?;
    assert!(run_with(&host, "not a document", &[FILE_KEY, SIGNER])?.is_err());
    // No document, and a store with an identity without its trust
    // credentials.
    let both = document(&BOTH);
    for credentials in [
        vec![FILE_KEY],
        vec![(LOCAL_PRINCIPAL_CREDENTIAL_NAME, both.as_bytes())],
    ] {
        let answer = command(
            &host.world.fixture,
            host.world.trust_state(),
            host.paths(),
            &credentials,
        )?;
        assert!(answer.is_err());
    }
    {
        let _serving = GatewayModeStoreLockV1::exclusive(&database)?;
        assert!(run(&host)?.is_err());
    }
    assert_eq!(written(&database)?, rows);
    // A store that can't say whether it notes a key file.
    rusqlite::Connection::open(&database)?.execute(
        "INSERT OR REPLACE INTO resident_records (kind, record_key, record)
         VALUES (1, x'00', x'ff')",
        [],
    )?;
    assert_eq!(run(&host)?, refused(&ResidentServeErrorV1::Store));
    Ok(())
}

/// With a backup, a run waits for a person key that a confirmed copy holds.
#[tokio::test]
async fn a_run_without_a_ready_person_key_records_no_grant() -> TestResult {
    let host = keyed()?;
    host.back_up()?;
    let stopped = {
        let serving = host.serve()?;
        eventually!(
            "no copy holds a key",
            host.copied()? && !host.key_file()?.host.held_keys.is_empty()
        );
        stop(&host, serving).await
    };
    stopped?;
    let mut file = host.key_file()?;
    file.host.held_keys.clear();
    fs::write(host.key_file_path(), file.seal(&KEY)?)?;

    let why = refusal(run(&host)?)?;
    assert!(why.contains("no person key is ready"), "{why}");
    assert!(grants(&host.world.fixture.path)?.is_empty());
    Ok(())
}

/// An erasure that is running refuses the run. Once it has finished, the run
/// records the grants under the person's next key.
#[tokio::test]
async fn a_run_waits_for_an_erasure_and_then_uses_the_next_key() -> TestResult {
    let host = keyed()?;
    let person = actor()?;
    let receipt = {
        let serving = undriven({
            let serving = host.serve()?;
            serving.person_key(person).await?;
            serving.person_key(other_actor()?).await?;
            serving
        })
        .await;
        let receipt = serving.erase("private-subject-data").await?;
        stop(&host, serving).await.map(|()| receipt)
    };
    let receipt = receipt?;
    let why = refusal(run(&host)?)?;
    assert!(why.contains("an erasure is running"), "{why}");
    assert!(grants(&host.world.fixture.path)?.is_empty());

    let stopped = {
        let serving = host.serve()?;
        serving.receipted(&receipt).await?;
        stop(&host, serving).await
    };
    stopped?;
    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    assert_eq!(person_epoch(&host, person)?, Some(2));
    assert_eq!(person_epoch(&host, other_actor()?)?, Some(1));
    Ok(())
}

/// An erasure that has to be repeated, and that the Principal can ask for,
/// refuses the run until it has run again.
#[tokio::test]
async fn a_run_is_refused_while_an_erasure_has_to_be_repeated() -> TestResult {
    let host = keyed()?;
    host.put_back_before_an_erasure().await?;
    freed(&host).await?;
    let why = refusal(run(&host)?)?;
    assert!(why.contains("has to be repeated"), "{why}");
    assert!(grants(&host.world.fixture.path)?.is_empty());

    let stopped = {
        let serving = host.serve()?;
        let again = serving.erase("private-subject-data").await?;
        serving.receipted(&again).await?;
        stop(&host, serving).await
    };
    stopped?;
    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    Ok(())
}

/// A rejected erasure request no longer holds its subject.
#[tokio::test]
async fn a_rejected_erasure_request_lets_the_run_record_the_grants() -> TestResult {
    let host = keyed()?;
    let stopped = {
        let serving = undriven(host.serve()?).await;
        serving.erase("private-subject-data").await?;
        stop(&host, serving).await
    };
    stopped?;
    let why = refusal(run(&host)?)?;
    assert!(why.contains("an erasure is running"), "{why}");

    reject_the_request(&host)?;
    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    assert_eq!(grants(&host.world.fixture.path)?.len(), 2);
    Ok(())
}

/// An erasure that has to be repeated, and that nobody here can ask for,
/// doesn't refuse the run.
#[tokio::test]
async fn a_repeat_that_nobody_here_can_ask_for_lets_the_run_record_the_grants() -> TestResult {
    let host = keyed()?;
    let backup = host.back_up_database()?;
    let stopped = {
        let serving = host.serve()?;
        let receipt = serving.erase("private-subject-data").await?;
        serving.receipted(&receipt).await?;
        stop(&host, serving).await
    };
    stopped?;
    // A start logs the erasure, if serving didn't.
    stop(&host, host.serve()?).await?;
    host.put_back(&backup)?;
    let mut file = host.key_file()?;
    for logged in &mut file.shared.log {
        if let ResidentDeletionV1::Erasure { person, .. } = &mut logged.deletion {
            *person = EntityId::from_ulid(Ulid::from_bytes([0x5e; 16]));
        }
    }
    fs::write(host.key_file_path(), file.seal(&KEY)?)?;

    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    assert_eq!(grants(&host.world.fixture.path)?.len(), 2);
    let stopped = {
        let serving = host.serve()?;
        eventually!(
            "the status doesn't show the repeat",
            host.status()
                .contains("Of those, nobody here can ask for: 1")
        );
        stop(&host, serving).await
    };
    stopped?;
    Ok(())
}

/// Set only in the child of
/// [`a_grants_purpose_shows_in_no_file_or_printed_line`], to the file that it
/// writes once it has run.
const RAN_FILE: &str = "PIGLOROS_TEST_PURPOSE_RAN";

/// Each form in which the purpose `purpose` could show in clear other than as
/// the bare word: its CBOR bytes, their hex and their `Debug` list.
fn purpose_forms(purpose: &str) -> TestResult<[Vec<u8>; 3]> {
    use std::fmt::Write as _;

    let plaintext = consent_purpose_plaintext(purpose)?;
    let hex = plaintext.iter().fold(String::new(), |mut hex, byte| {
        write!(hex, "{byte:02x}").ok();
        hex
    });
    let listed = format!("{plaintext:?}");
    let listed = listed.trim_matches(['[', ']']).as_bytes().to_vec();
    Ok([plaintext, hex.into_bytes(), listed])
}

/// Whether `written` holds `word` by itself: not as a part of a longer word or
/// of an operation's name, such as `session.read`.
fn says(written: &[u8], word: &[u8]) -> bool {
    let joined = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-');
    written
        .windows(word.len())
        .enumerate()
        .any(|(start, window)| {
            let before = written[..start].last();
            let after = written.get(start + word.len());
            window == word
                && !before.is_some_and(|byte| joined(byte) || *byte == b'.')
                && !after.is_some_and(joined)
        })
}

/// The purpose of [`PURPOSES`] that `written` shows in any form.
fn shown_purpose(written: &[u8]) -> TestResult<Option<&'static str>> {
    for purpose in PURPOSES {
        let formed = purpose_forms(purpose)?
            .iter()
            .any(|form| shows(written, form));
        if formed || says(written, purpose.as_bytes()) {
            return Ok(Some(purpose));
        }
    }
    Ok(None)
}

fn assert_no_purpose(written: &[u8], place: &str) -> TestResult {
    let shown = shown_purpose(written)?;
    let text = String::from_utf8_lossy(written);
    assert_eq!(shown, None, "{place} shows a purpose: {text}");
    Ok(())
}

/// The search finds each purpose in each form in which it could show, in a
/// stored value too, and no longer word or operation's name.
#[test]
fn each_form_of_a_purpose_is_found() -> TestResult {
    for purpose in PURPOSES {
        let [bytes, hex, listed] = purpose_forms(purpose)?;
        let samples = [
            bytes,
            hex,
            listed,
            purpose.into(),
            format!("purpose={purpose}").into_bytes(),
            format!("{{\"purpose\":\"{purpose}\"}}").into_bytes(),
            format!("the purpose is {purpose}.").into_bytes(),
        ];
        let directory = private(None)?;
        let database = text(&directory.path().join("samples.db"))?;
        let connection = rusqlite::Connection::open(&database)?;
        connection.execute_batch("CREATE TABLE samples (value)")?;
        for sample in samples {
            assert_eq!(shown_purpose(&sample)?, Some(purpose));
            connection.execute("INSERT INTO samples VALUES (?1)", [&sample])?;
            assert_eq!(rows_showing_a_purpose(&database)?, ["samples"]);
            connection.execute("DELETE FROM samples", [])?;
        }
    }
    for other in ["session.read", "already", "read_only", "cooperation"] {
        assert_eq!(shown_purpose(other.as_bytes())?, None, "{other}");
    }
    Ok(())
}

/// The tables, `authority_state` left out, that hold a value which shows a
/// purpose. That one holds the purposes of the Principal's authority grants in
/// clear, so that a permission is checked without a key.
fn rows_showing_a_purpose(database: &str) -> TestResult<Vec<String>> {
    use rusqlite::types::ValueRef;

    let connection = rusqlite::Connection::open(database)?;
    let mut tables = connection.prepare(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name <> 'authority_state'",
    )?;
    let names = tables
        .query_map([], |row| row.get(0))?
        .collect::<Result<Vec<String>, _>>()?;
    let mut showing = Vec::new();
    for table in names {
        let mut statement = connection.prepare(&format!("SELECT * FROM \"{table}\""))?;
        let columns = statement.column_count();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            for column in 0..columns {
                if let ValueRef::Blob(value) | ValueRef::Text(value) = row.get_ref(column)? {
                    if shown_purpose(value)?.is_some() {
                        showing.push(table.clone());
                    }
                }
            }
        }
    }
    Ok(showing)
}

/// Record the consents, have a run refused and serve what they govern, check
/// the stored rows and the errors, and write `ran_file`.
async fn serve_the_consents(ran_file: &Path) -> TestResult {
    let host = keyed()?;
    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    let why = refusal(run_with(&host, &document(&[WRITING_WITHOUT_EXPORT]), &[])?)?;
    assert_no_purpose(why.as_bytes(), "the refused run")?;
    let stopped = {
        let serving = host.serve()?;
        let body = Some(json!({"name": "governed"}));
        let (status, _) = call(&serving.app, "POST", "/v1/timelines", body).await?;
        assert_eq!(status, StatusCode::CREATED);
        let showing = rows_showing_a_purpose(&host.world.fixture.path)?;
        assert!(showing.is_empty(), "{showing:?}");
        assert_no_purpose(host.status().as_bytes(), "the status file")?;
        serving.stop().await
    };
    stopped?;
    fs::write(ran_file, "ran")?;
    Ok(())
}

/// Neither a stored row, the status file, a refused run nor a printed line
/// shows the purpose of a recorded grant. The scenario runs in a process
/// of its own, so that what it prints can be read.
#[tokio::test]
async fn a_grants_purpose_shows_in_no_file_or_printed_line() -> TestResult {
    if let Some(ran_file) = std::env::var_os(RAN_FILE) {
        return serve_the_consents(Path::new(&ran_file)).await;
    }
    let directory = private(None)?;
    let ran_file = directory.path().join("ran");
    let test =
        "resident_service::tests::consents::a_grants_purpose_shows_in_no_file_or_printed_line";
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(RAN_FILE, &ran_file)
        .output()?;
    let printed = [output.stdout, output.stderr].concat();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&printed)
    );
    // The child ran the scenario, or it wrote nothing.
    assert_eq!(fs::read_to_string(&ran_file)?, "ran");
    assert_no_purpose(&printed, "a printed line")
}

/// After the key file is lost and the host starts again without it, an old
/// revision answers 410 and the recorded permissions still work.
#[tokio::test]
async fn permissions_work_after_starting_again_without_the_old_file() -> TestResult {
    let host = keyed()?;
    assert_eq!(run(&host)?, Ok(ProvisionOutcomeV1::Done));
    let uri = {
        let serving = host.serve()?;
        let uri = preference_uri(&serving.created_preference("first").await?)?;
        stop(&host, serving).await.map(|()| uri)
    };
    let uri = uri?;
    fs::remove_file(host.key_file_path())?;
    let report = host.report(&["start-again-without-old-file", &host.world.fixture.path])?;
    assert!(report.contains("erased now: 1."), "{report}");

    let stopped = {
        let serving = host.serve()?;
        assert_eq!(serving.status_of(&uri).await?, StatusCode::GONE);
        let (_, session) = call(&serving.app, "GET", "/v1/session", None).await?;
        assert_eq!(session["consents"].as_array().map(Vec::len), Some(2));
        let body = Some(json!({"name": "governed"}));
        let (status, _) = call(&serving.app, "POST", "/v1/timelines", body).await?;
        assert_eq!(status, StatusCode::CREATED);
        serving.stop().await
    };
    stopped?;
    Ok(())
}
