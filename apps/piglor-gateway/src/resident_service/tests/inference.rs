//! The Gateway beside an inference service, which keeps a real key file behind
//! a real socket and departs from its part where a test says so.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::thread;

use pos_core::{ResidentRetentionEndV1, ResidentStartQueryV1};
use pos_crypto::resident::channel::{
    resident_channel_frame_length_v1, resident_channel_frame_v1, ResidentChannelAnswerV1 as Answer,
    ResidentChannelFilePlanV1, ResidentChannelFileV1, ResidentChannelKeyV1, ResidentChannelPlaceV1,
    ResidentChannelRefusalV1, ResidentChannelRequestV1 as Request, ResidentChannelStateV1,
};
use pos_resident_keys::{
    ResidentFileActionsV1, ResidentFilePlanV1, ResidentKeyFactV1, ResidentPlaceAnswerV1,
};

use super::*;
use crate::executor::counterfactual::records::{
    ClaimRecordV1, ConsentRefsV1, CounterfactualKindV1, EventRefV1, ParentCutV1, RoomRevisionRefV1,
};
use crate::executor::StoreExecutor;
use crate::resident_service::inference::link::LinkV1;
use crate::resident_service::inference::{news, user_id, wire};
use crate::resident_service::{
    InferenceKeysV1, InferencePlacesV1, NoProvenanceKeyV1, ProvenanceClosedV1 as Closed,
};

const INFERENCE: ResidentHolderV1 = ResidentHolderV1::Inference;
const WAIT: Duration = Duration::from_mins(1);

/// What the service does with one question.
enum Turn {
    Serve,
    Say(Answer),
    /// Send these bytes and close the connection.
    Bytes(Vec<u8>),
    /// Never answer it.
    Silent,
    /// Do what was asked and close the connection before the answer.
    Lost,
}

type Script = Box<dyn FnMut(&Request, Option<&mut ResidentKeyHolder>) -> Turn + Send>;

fn serve_all() -> Script {
    Box::new(|_, _| Turn::Serve)
}

/// Do `turn` the first time that `met` holds.
fn once(met: fn(&Request) -> bool, turn: Turn) -> Script {
    let mut turn = Some(turn);
    Box::new(move |request, _| {
        Some(request)
            .filter(|request| met(request))
            .and_then(|_| turn.take())
            .unwrap_or(Turn::Serve)
    })
}

const fn is_start(request: &Request) -> bool {
    matches!(request, Request::Start)
}

const fn is_begin(request: &Request) -> bool {
    matches!(request, Request::Begin(_))
}

const fn is_finish(request: &Request) -> bool {
    matches!(request, Request::Finish)
}

const fn is_sync(request: &Request) -> bool {
    matches!(request, Request::Sync { .. })
}

const fn is_reserve(request: &Request) -> bool {
    matches!(request, Request::Reserve { .. })
}

const fn is_hand_out(request: &Request) -> bool {
    matches!(request, Request::HandOut { .. })
}

const fn is_release(request: &Request) -> bool {
    matches!(request, Request::Release { .. })
}

const fn is_destroy(request: &Request) -> bool {
    matches!(request, Request::Destroy { .. })
}

/// An inference service that runs as the user of the test.
struct Service {
    state: TempDir,
    run: TempDir,
    asked: Arc<Mutex<Vec<Request>>>,
    script: Arc<Mutex<Script>>,
}

fn config(state: &Path) -> ResidentKeyConfigV1 {
    ResidentKeyConfigV1 {
        holder: INFERENCE,
        state_directory: state.to_path_buf(),
        roles: vec![ResidentRoleV1::Provenance],
        second_place: None,
        other_directories: Vec::new(),
    }
}

impl Service {
    /// A running service without a key file.
    fn switched_off() -> TestResult<Self> {
        let service = Self {
            state: private(None)?,
            run: private(None)?,
            asked: Arc::default(),
            script: Arc::new(Mutex::new(serve_all())),
        };
        fs::set_permissions(service.run.path(), Permissions::from_mode(0o750))?;
        fs::write(
            service.run.path().join("passwd"),
            format!(
                "root:x:0:0::/:/bin/sh\npigloros-inference:x:{}:7::/:/bin/false\n",
                rustix::process::geteuid().as_raw()
            ),
        )?;
        let listener = UnixListener::bind(service.places().socket)?;
        let state = service.state.path().to_path_buf();
        let asked = Arc::clone(&service.asked);
        let script = Arc::clone(&service.script);
        thread::spawn(move || {
            for mut stream in listener.incoming().map_while(Result::ok) {
                converse(&mut stream, &state, &asked, &script);
            }
        });
        Ok(service)
    }

    fn switched_on() -> TestResult<Self> {
        let service = Self::switched_off()?;
        let created =
            ResidentKeyHolder::create(config(service.state.path()), Zeroizing::new(KEY), None)?;
        drop(created);
        Ok(service)
    }

    fn places(&self) -> InferencePlacesV1 {
        InferencePlacesV1 {
            socket: self.run.path().join("keys.sock"),
            users: self.run.path().join("passwd"),
            answer_limit: WAIT,
            first_pause: TICK,
            longest_pause: TICK * 2,
            ..InferencePlacesV1::default()
        }
    }

    fn play(&self, script: Script) {
        *self.script.lock().unwrap_or_else(PoisonError::into_inner) = script;
    }

    fn asked(&self) -> Vec<Request> {
        let asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        asked.clone()
    }

    fn count(&self, met: fn(&Request) -> bool) -> usize {
        self.asked().iter().filter(|request| met(request)).count()
    }

    fn key_file_path(&self) -> PathBuf {
        self.state.path().join("provenance-keys.v1")
    }

    fn key_file(&self) -> TestResult<ResidentKeyFileV1> {
        let bytes = fs::read(self.key_file_path())?;
        Ok(ResidentKeyFileV1::open(&bytes, &KEY, INFERENCE)?)
    }

    fn holds(&self, key_id: [u8; 16]) -> TestResult<bool> {
        let file = self.key_file()?;
        Ok(file
            .shared
            .keys
            .iter()
            .any(|entry| entry.key.id() == key_id))
    }
}

fn read_request(stream: &mut UnixStream) -> Option<Request> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).ok()?;
    let mut document = vec![0; resident_channel_frame_length_v1(prefix).ok()?];
    stream.read_exact(&mut document).ok()?;
    Request::from_bytes(&document).ok()
}

/// Answer one connection. The key file is closed at its end.
fn converse(
    stream: &mut UnixStream,
    state: &Path,
    asked: &Mutex<Vec<Request>>,
    script: &Mutex<Script>,
) {
    let mut holder = None;
    while let Some(request) = read_request(stream) {
        asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request.clone());
        let turn = {
            let mut script = script.lock().unwrap_or_else(PoisonError::into_inner);
            script(&request, holder.as_mut())
        };
        let answer = match turn {
            Turn::Serve => answer(&mut holder, state, request),
            Turn::Say(answer) => Some(answer),
            Turn::Silent => continue,
            Turn::Lost => {
                answer(&mut holder, state, request);
                None
            }
            Turn::Bytes(bytes) => {
                stream.write_all(&bytes).ok();
                None
            }
        };
        let frame = answer
            .and_then(|answer| answer.to_bytes().ok())
            .and_then(|document| resident_channel_frame_v1(&document).ok());
        let Some(frame) = frame else {
            return;
        };
        stream.write_all(&frame).ok();
    }
}

fn file_plan(plan: ResidentChannelFilePlanV1) -> ResidentFilePlanV1 {
    ResidentFilePlanV1 {
        file_id: plan.file_id,
        number: plan.number,
        actions: ResidentFileActionsV1 {
            log: plan.log,
            destroy: plan.destroy,
            mark: plan.mark,
        },
    }
}

/// What the service answers by its own rules, or none if it closes the
/// connection.
fn answer(
    opened: &mut Option<ResidentKeyHolder>,
    state: &Path,
    request: Request,
) -> Option<Answer> {
    let now = WallTime::now();
    if matches!(request, Request::Hello) {
        return Some(Answer::Hello { holder: INFERENCE });
    }
    if matches!(request, Request::Start) {
        *opened = None;
        if !config(state).key_file_there() {
            return Some(Answer::Missing);
        }
        *opened = ResidentKeyHolder::open(config(state), Zeroizing::new(KEY)).ok();
        return Some(
            opened
                .as_ref()
                .map_or(Answer::Unreadable, |holder| Answer::Read {
                    file: said(holder.facts()),
                    second_place: None,
                }),
        );
    }
    let holder = opened.as_mut()?;
    let answer = match request {
        Request::Begin(plan) => holder
            .begin_file_start(&file_plan(plan), now)
            .map_or(Answer::Stale, |left| Answer::Begun { left: left.entries }),
        Request::Finish => {
            if holder.finish_start().is_err() {
                return None;
            }
            Answer::Finished {
                note: holder.store_note().file,
            }
        }
        Request::Sync { noted } => {
            let note = holder.store_note().file;
            Answer::State(ResidentChannelStateV1 {
                note: (note.number > noted).then_some(note),
                ..state_of_service()
            })
        }
        Request::Reserve { kept_out_of_copy } => Answer::Reserved {
            key_id: if kept_out_of_copy {
                holder.make_kept_out_key(ResidentRoleV1::Provenance).ok()
            } else {
                holder.take_ready(ResidentRoleV1::Provenance).ok().flatten()
            },
        },
        Request::HandOut { key_id } => match holder.mark_handed_out(key_id) {
            Ok(()) | Err(ResidentKeyErrorV1::UnknownKey) => Answer::Done,
            Err(_) => return None,
        },
        Request::Release { key_id } => {
            holder.give_back(key_id);
            Answer::Done
        }
        Request::Destroy { deletion, time } => {
            holder
                .destroy(deletion, time, now)
                .map_or(Answer::DoesNotFit, |note| Answer::Destroyed {
                    note: note.map(|note| note.file),
                })
        }
        Request::Hello | Request::Start | Request::Refused(_) => return None,
    };
    holder.make_keys().ok();
    Some(answer)
}

const fn state_of_service() -> ResidentChannelStateV1 {
    ResidentChannelStateV1 {
        ready: 5,
        note: None,
        receipt: None,
        deletions_not_final: 0,
        backup_proven: false,
        second_place: None,
        full: false,
    }
}

/// The facts of a key file as the service says them.
fn said(facts: ResidentFileFactsV1) -> ResidentChannelFileV1 {
    ResidentChannelFileV1 {
        file_id: facts.file_id,
        number: facts.number,
        dropped_through: facts.dropped_through,
        just_restored: facts.just_restored,
        stands_in: facts.stands_in,
        backup: facts.backup,
        confirmed_number: facts.confirmed_number,
        keys: facts
            .keys
            .iter()
            .map(|key| ResidentChannelKeyV1 {
                key_id: key.key_id,
                role: key.role,
                handed_out: key.handed_out,
                kept_out_of_copy: key.kept_out_of_copy,
            })
            .collect(),
        held_numbers: facts
            .log
            .iter()
            .filter(|fact| fact.held)
            .map(|fact| fact.entry.number)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        log: facts.log.into_iter().map(|fact| fact.entry).collect(),
    }
}

const fn room(byte: u8) -> EntityId {
    EntityId::from_ulid(Ulid::from_bytes([byte; 16]))
}

fn retention(room: EntityId, key_id: [u8; 16]) -> ResidentDeletionV1 {
    ResidentDeletionV1::RetentionEnded {
        room,
        key_ids: vec![key_id],
    }
}

/// A claim whose members were made from `room`.
fn claim_from(room: EntityId, kind: CounterfactualKindV1, member_count: u8) -> ClaimRecordV1 {
    let other = Ulid::from_bytes([0x66; 16]);
    ClaimRecordV1 {
        kind,
        principal_id: other,
        actor_entity_id: other,
        preview_id: other,
        scenario_room: RoomRevisionRefV1 {
            room_id: room.inner(),
            revision: 1,
            provenance_digest: [1; 32],
        },
        parent_cut: ParentCutV1 {
            timeline_id: other,
            seq: 1,
        },
        horizon_ticks: 1,
        profile_id: "deterministic-local-v1".to_owned(),
        profile_digest: [2; 32],
        trust_policy_digest: [3; 32],
        consent_refs: ConsentRefsV1 {
            room: other,
            grant: other,
        },
        member_count,
        request_content_ref: EventRefV1 {
            timeline_id: other,
            event_id: other,
        },
        mode_profile_digest: [4; 32],
    }
}

/// Serve `host` beside the service at `places`.
fn serve_beside(host: &Host, places: InferencePlacesV1) -> TestResult<Serving> {
    let (gateway, mut started, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    started.inference = places;
    let driver = LocalErasureDriverTaskV1::spawn_every(&gateway, started, TICK);
    Ok(Serving {
        app: router(state_of(&gateway)),
        gateway,
        driver,
    })
}

/// The rows of every provenance key.
async fn rows(store: &StoreExecutor) -> Vec<ResidentKeyRowV1> {
    let query = ResidentStartQueryV1 {
        holder: INFERENCE,
        log_grants: Vec::new(),
        principal_grant: None,
    };
    in_executor(store, move |rows| rows.resident_start_facts(&query))
        .await
        .map(|facts| facts.keys)
        .unwrap_or_default()
}

async fn states(store: &StoreExecutor) -> Vec<ResidentKeyStateV1> {
    rows(store).await.iter().map(|row| row.state).collect()
}

async fn end_retention(store: &StoreExecutor, room: EntityId) -> Option<ResidentRetentionEndV1> {
    in_executor(store, move |rows| rows.end_resident_room_retention(room)).await
}

/// Commit a row for a key that the service has reserved.
fn assign_row(
    rows: &mut dyn ResidentKeyStorePortV1,
    key_id: [u8; 16],
    room: EntityId,
) -> Result<(), ResidentKeyStoreErrorV1> {
    let highest = rows.resident_highest_time()?;
    let assignment = ResidentKeyAssignmentV1::Provenance { room };
    rows.assign_resident_key(key_id, assignment, false, highest)
}

/// Each room gets one key, which is handed out before its first use and only
/// then. A Fork and the members of an ensemble use the key of their room, and
/// one that the room lacks is assigned to it.
#[tokio::test]
async fn a_room_and_its_forks_share_one_key() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let fork = claim_from(room(1), CounterfactualKindV1::Fork, 1);
    let ensemble = claim_from(room(2), CounterfactualKindV1::Ensemble, 3);
    let stopped = {
        let serving = serve_beside(&host, service.places())?;
        let gateway = &serving.gateway;
        eventually!(
            "the start never finished",
            gateway.provenance_keys().is_ok()
        );

        let first = gateway.room_provenance_key(room(1), false).await?;
        assert_eq!(gateway.room_provenance_key(room(1), false).await?, first);
        assert_eq!(gateway.member_provenance_key(&fork, false).await?, first);
        let second = gateway.member_provenance_key(&ensemble, false).await?;
        assert_ne!(second, first);
        assert_eq!(gateway.room_provenance_key(room(2), false).await?, second);
        let third = gateway.room_provenance_key(room(3), true).await?;

        let mut found: Vec<_> = rows(&gateway.store)
            .await
            .iter()
            .map(|row| (row.key_id, row.assignment.room(), row.kept_out_of_copy))
            .collect();
        found.sort_unstable();
        let mut expected = vec![
            (first, Some(room(1)), false),
            (second, Some(room(2)), false),
            (third, Some(room(3)), true),
        ];
        expected.sort_unstable();
        assert_eq!(found, expected);
        let handed_out = service.key_file()?.host.handed_out;
        for key_id in [first, second, third] {
            assert!(handed_out.contains(&key_id));
        }
        assert_eq!(service.count(is_hand_out), 3);

        // The store's number for the key file follows it, and one connection
        // serves all of this.
        eventually!("the last number was never noted", {
            let number = NonZeroU64::new(service.key_file()?.shared.number);
            let last = service.asked().pop();
            last == Some(Request::Sync { noted: number })
        });
        assert_eq!(service.count(is_start), 1);
        eventually!(
            "a note stayed due",
            gateway.provenance_keys() == Ok(state_of_service())
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// Two assignments for one room at once leave it with one key.
#[tokio::test]
async fn assignments_for_one_room_at_once_give_one_key() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let stopped = {
        let serving = serve_beside(&host, service.places())?;
        eventually!(
            "the start never finished",
            serving.gateway.provenance_keys().is_ok()
        );
        let (one, other) = tokio::join!(
            serving.gateway.room_provenance_key(room(1), false),
            serving.gateway.room_provenance_key(room(1), false)
        );
        assert_eq!(one?, other?);
        assert_eq!(rows(&serving.gateway.store).await.len(), 1);
        assert_eq!(service.count(is_reserve), 1);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// While the service drops the connection no key is given. Afterwards the key
/// of a room is handed out again before it is used.
#[tokio::test]
async fn a_lost_connection_closes_and_a_new_start_opens() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let stopped = {
        let serving = serve_beside(&host, service.places())?;
        eventually!(
            "the start never finished",
            serving.gateway.provenance_keys().is_ok()
        );
        let key_id = serving.gateway.room_provenance_key(room(1), false).await?;

        service.play(Box::new(|request, _| {
            if is_start(request) {
                Turn::Bytes(Vec::new())
            } else if is_sync(request) {
                Turn::Bytes(vec![0])
            } else {
                Turn::Serve
            }
        }));
        eventually!(
            "the lost connection was never noticed",
            serving.gateway.provenance_keys() == Err(Closed::Away)
        );
        assert_eq!(
            serving.gateway.room_provenance_key(room(1), false).await,
            Err(NoProvenanceKeyV1)
        );

        service.play(serve_all());
        eventually!(
            "the start never finished",
            serving.gateway.provenance_keys().is_ok()
        );
        assert_eq!(
            serving.gateway.room_provenance_key(room(1), false).await?,
            key_id
        );
        assert_eq!(service.count(is_hand_out), 2);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// An assignment that is given up while the service owes it an answer ends the
/// connection, so its late answer is never taken for another.
#[tokio::test]
async fn an_assignment_that_is_given_up_ends_the_connection() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let stopped = {
        let serving = serve_beside(&host, service.places())?;
        let gateway = serving.gateway.clone();
        eventually!(
            "the start never finished",
            gateway.provenance_keys().is_ok()
        );
        service.play(once(is_hand_out, Turn::Silent));
        let asking = tokio::spawn({
            let gateway = gateway.clone();
            async move { gateway.room_provenance_key(room(1), false).await }
        });
        eventually!("no key was handed out", service.count(is_hand_out) == 1);
        asking.abort();
        assert!(asking.await.is_err());

        let mut given;
        eventually!("no key was given", {
            given = gateway.room_provenance_key(room(1), false).await;
            given.is_ok()
        });
        let found: Vec<_> = rows(&gateway.store)
            .await
            .iter()
            .map(|row| row.key_id)
            .collect();
        assert_eq!(found, [given?]);
        assert_eq!(service.count(is_start), 2);
        drop(gateway);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// The end of a room's retention destroys its key, and the room gets no other.
#[tokio::test]
async fn an_ended_retention_destroys_the_key_while_serving() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let stopped = {
        let serving = serve_beside(&host, service.places())?;
        eventually!(
            "the start never finished",
            serving.gateway.provenance_keys().is_ok()
        );
        let key_id = serving.gateway.room_provenance_key(room(1), false).await?;
        let other = serving.gateway.room_provenance_key(room(2), false).await?;
        service.play(Box::new(|request, _| {
            if is_destroy(request) {
                Turn::Say(Answer::DoesNotFit)
            } else {
                Turn::Serve
            }
        }));
        let ended = end_retention(&serving.gateway.store, room(1))
            .await
            .ok_or("not ended")?;
        let destroy = Request::Destroy {
            deletion: retention(room(1), key_id),
            time: ended.time,
        };
        // A deletion that doesn't fit is asked for again, and its row waits.
        eventually!("it was not asked for again", service.count(is_destroy) > 1);
        assert!(service.asked().contains(&destroy));
        assert!(states(&serving.gateway.store)
            .await
            .contains(&ResidentKeyStateV1::DestructionPending));
        assert!(serving.gateway.provenance_keys().is_ok());

        service.play(serve_all());
        eventually!(
            "the key was never destroyed",
            states(&serving.gateway.store)
                .await
                .contains(&ResidentKeyStateV1::Destroyed)
        );
        assert!(!service.holds(key_id)?);
        assert!(service.holds(other)?);

        assert_eq!(
            serving.gateway.room_provenance_key(room(1), false).await,
            Err(NoProvenanceKeyV1)
        );
        assert_eq!(service.count(is_release), 1);
        assert_eq!(
            serving.gateway.room_provenance_key(room(2), false).await?,
            other
        );
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A key that is destroyed is not asked for again when another one ends.
#[tokio::test]
async fn only_what_waits_to_be_destroyed_is_asked_for() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    let started = LinkV1::start(&service.places(), &gateway.store).await;
    let mut link = started?;
    for byte in [1, 2] {
        let given = link.assign(&gateway.store, room(byte), false).await?;
        assert!(given.is_some());
        end_retention(&gateway.store, room(byte))
            .await
            .ok_or("not ended")?;
        link.sync(&gateway.store).await?;
    }
    assert_eq!(service.count(is_destroy), 2);
    drop(link);
    gateway.shutdown().await?;
    Ok(())
}

/// A room with a key whose retention has ended while the service was away.
async fn ended_while_away(host: &Host, service: &Service) -> TestResult<[u8; 16]> {
    let key_id = {
        let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
        let places = service.places();
        let given = match LinkV1::start(&places, &gateway.store).await {
            Ok(mut link) => link.assign(&gateway.store, room(1), false).await,
            Err(closed) => Err(closed),
        };
        let ended = end_retention(&gateway.store, room(1)).await;
        gateway.shutdown().await?;
        ended.zip(given?)
    };
    let (_, key_id) = key_id.ok_or("no key was given")?;
    Ok(key_id)
}

/// A key whose room's retention ended while the service was away is destroyed
/// by the next start alone.
#[tokio::test]
async fn a_start_finishes_what_ended_while_away() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let key_id = ended_while_away(&host, &service).await?;
    assert!(service.holds(key_id)?);
    let stopped = {
        let serving = serve_beside(&host, service.places())?;
        let gateway = &serving.gateway;
        eventually!(
            "the start never finished",
            gateway.provenance_keys().is_ok()
        );
        assert_eq!(
            states(&gateway.store).await,
            [ResidentKeyStateV1::Destroyed]
        );
        assert!(!service.holds(key_id)?);
        assert_eq!(service.count(is_destroy), 0);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A key whose log entry doesn't fit stays in the key file, and its row stays
/// pending, until there is room.
#[tokio::test]
async fn a_start_leaves_the_rows_of_kept_keys_pending() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let key_id = ended_while_away(&host, &service).await?;
    service.play(Box::new(move |request, holder| match (request, holder) {
        (Request::Begin(plan), Some(holder)) => {
            let mut plan = file_plan(plan.clone());
            plan.actions = ResidentFileActionsV1::default();
            holder
                .begin_file_start(&plan, WallTime::now())
                .map_or(Turn::Silent, |_| {
                    Turn::Say(Answer::Begun {
                        left: vec![retention(room(1), key_id)],
                    })
                })
        }
        _ => Turn::Serve,
    }));
    let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    let started = LinkV1::start(&service.places(), &gateway.store).await;
    let mut link = started?;
    assert_eq!(
        states(&gateway.store).await,
        [ResidentKeyStateV1::DestructionPending]
    );
    assert_eq!(link.sync(&gateway.store).await?.ready, 5);
    assert_eq!(
        states(&gateway.store).await,
        [ResidentKeyStateV1::Destroyed]
    );
    assert!(!service.holds(key_id)?);
    drop(link);
    gateway.shutdown().await?;
    Ok(())
}

/// Another assignment of the room that commits first wins: the spare key is
/// released and the key of the row is used.
#[tokio::test]
async fn the_row_of_another_assignment_wins() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    let started = LinkV1::start(&service.places(), &gateway.store).await;
    let mut link = started?;
    let (winner, won) = std::sync::mpsc::channel();
    let store = gateway.store.clone();
    let runtime = tokio::runtime::Handle::current();
    service.play(Box::new(move |request, holder| {
        if let Some(holder) = holder.filter(|_| is_reserve(request)) {
            let taken = holder.take_ready(ResidentRoleV1::Provenance);
            let key_id = taken.ok().flatten().unwrap_or_default();
            runtime.block_on(in_executor(&store, move |rows| {
                assign_row(rows, key_id, room(1))
            }));
            winner.send(key_id).ok();
        }
        Turn::Serve
    }));
    let given = link.assign(&gateway.store, room(1), false).await?;
    let won = won.recv()?;
    assert_eq!(given, Some(won));
    assert_eq!(rows(&gateway.store).await.len(), 1);
    let asked = service.asked();
    let [.., release, hand_out] = asked.as_slice() else {
        return Err("too few questions".into());
    };
    assert!(matches!(release, Request::Release { key_id } if *key_id != won));
    assert_eq!(hand_out, &Request::HandOut { key_id: won });
    service.play(serve_all());
    drop(link);
    gateway.shutdown().await?;
    Ok(())
}

/// A commit that failed although the store has its row keeps the key.
#[tokio::test]
async fn a_row_of_an_unknown_commit_keeps_its_key() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    let started = LinkV1::start(&service.places(), &gateway.store).await;
    let mut link = started?;
    let store = gateway.store.clone();
    let runtime = tokio::runtime::Handle::current();
    service.play(Box::new(move |request, holder| {
        let reserved = holder
            .filter(|_| is_reserve(request))
            .and_then(|holder| holder.take_ready(ResidentRoleV1::Provenance).ok().flatten());
        let Some(key_id) = reserved else {
            return Turn::Serve;
        };
        runtime.block_on(in_executor(&store, move |rows| {
            assign_row(rows, key_id, room(1))
        }));
        Turn::Say(Answer::Reserved {
            key_id: Some(key_id),
        })
    }));
    let given = link.assign(&gateway.store, room(1), false).await?;
    let found: Vec<_> = rows(&gateway.store)
        .await
        .iter()
        .map(|row| Some(row.key_id))
        .collect();
    assert_eq!(found, [given]);
    assert_eq!(service.count(is_release), 0);
    assert_eq!(service.count(is_hand_out), 1);
    service.play(serve_all());
    drop(link);
    gateway.shutdown().await?;
    Ok(())
}

/// No key is given when none is left, when the store takes no row, and when it
/// is shut down.
#[tokio::test]
async fn no_key_is_given_without_one_left_or_without_the_store() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    let started = LinkV1::start(&service.places(), &gateway.store).await;
    let mut link = started?;
    service.play(once(
        is_reserve,
        Turn::Say(Answer::Reserved { key_id: None }),
    ));
    assert_eq!(link.assign(&gateway.store, room(1), false).await, Ok(None));
    assert!(rows(&gateway.store).await.is_empty());

    host.sql(
        "CREATE TRIGGER deny BEFORE INSERT ON resident_records
         BEGIN SELECT RAISE(ABORT, 'denied'); END",
    )?;
    assert_eq!(link.assign(&gateway.store, room(1), false).await, Ok(None));
    assert_eq!(service.count(is_release), 1);
    drop(link);
    // A start whose store step fails isn't finished.
    let refused = LinkV1::start(&service.places(), &gateway.store).await;
    assert_eq!(refused.err(), Some(Closed::Away));
    host.sql("DROP TRIGGER deny")?;
    let started = LinkV1::start(&service.places(), &gateway.store).await;
    let mut link = started?;

    gateway.shutdown().await?;
    assert_eq!(link.assign(&gateway.store, room(1), false).await, Ok(None));
    assert!(link.sync(&gateway.store).await.is_ok());
    assert_eq!(service.asked().last(), Some(&Request::Sync { noted: None }));
    drop(link);
    let refused = LinkV1::start(&service.places(), &gateway.store).await;
    assert_eq!(refused.err(), Some(Closed::Away));
    Ok(())
}

/// A refused start is told to the service and stays recorded, and nothing else
/// of the Gateway is closed.
#[tokio::test]
async fn a_refused_start_is_recorded_and_told() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let older = fs::read(service.key_file_path())?;
    let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    let started = LinkV1::start(&service.places(), &gateway.store).await;
    let mut link = started?;
    // The store's note passes the number of the older file.
    let given = link.assign(&gateway.store, room(1), false).await?;
    assert!(given.is_some());
    link.sync(&gateway.store).await?;
    drop(link);
    gateway.shutdown().await?;
    drop(gateway);
    fs::remove_file(service.key_file_path())?;

    let refused = Err(Closed::Refused(ResidentStartRefusalV1::KeyFileLostOrOld));
    let stopped = {
        let serving = serve_beside(&host, service.places())?;
        // A lost file, then an older one, then one that can't be read.
        for content in [None, Some(older), Some(b"no key file".to_vec())] {
            if let Some(content) = content {
                fs::write(service.key_file_path(), content)?;
                fs::set_permissions(service.key_file_path(), Permissions::from_mode(0o600))?;
            }
            let starts = service.count(is_start);
            eventually!(
                "no new start was made",
                service.count(is_start) > starts + 1
            );
            eventually!("no refusal", serving.gateway.provenance_keys() == refused);
            for _ in 0..20 {
                assert_eq!(serving.gateway.provenance_keys(), refused);
                tokio::time::sleep(TICK / 4).await;
            }
        }
        assert!(service.asked().contains(&Request::Refused(
            ResidentChannelRefusalV1::KeyFileLostOrOld
        )));
        assert_eq!(
            serving.gateway.room_provenance_key(room(1), false).await,
            Err(NoProvenanceKeyV1)
        );
        assert_eq!(serving.status_of("/health").await?, StatusCode::OK);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A start, once more if the first connection is lost.
async fn start_through(places: &InferencePlacesV1, store: &StoreExecutor) -> TestResult<LinkV1> {
    let first = LinkV1::start(places, store).await;
    match first {
        Ok(link) => Ok(link),
        Err(closed) => {
            assert_eq!(closed, Closed::Away);
            let again = LinkV1::start(places, store).await;
            Ok(again?)
        }
    }
}

/// The key of room 1, asked for once more on a new connection if the first is
/// lost.
async fn assign_through(
    link: LinkV1,
    service: &Service,
    store: &StoreExecutor,
) -> TestResult<(LinkV1, [u8; 16])> {
    let mut link = link;
    let assigned = link.assign(store, room(1), false).await;
    let given = match assigned {
        Ok(given) => given,
        Err(closed) => {
            assert_eq!(closed, Closed::Away);
            link = start_through(&service.places(), store).await?;
            // The start marks the key of every row.
            let handed_out = service.key_file()?.host.handed_out;
            for row in rows(store).await {
                assert!(handed_out.contains(&row.key_id));
            }
            link.assign(store, room(1), false).await?
        }
    };
    Ok((link, given.ok_or("no key was given")?))
}

/// A sync, once more on a new connection if the first is lost.
async fn sync_through(
    link: LinkV1,
    places: &InferencePlacesV1,
    store: &StoreExecutor,
) -> TestResult {
    let mut link = link;
    let synced = link.sync(store).await;
    if let Err(closed) = synced {
        assert_eq!(closed, Closed::Away);
        link = start_through(places, store).await?;
        link.sync(store).await?;
    }
    drop(link);
    Ok(())
}

/// Start, assign and destroy, with the connection lost once at `met`.
async fn lost_once(met: fn(&Request) -> bool, turn: Turn) -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    let places = service.places();
    service.play(once(met, turn));

    let link = start_through(&places, &gateway.store).await?;
    let (link, key_id) = assign_through(link, &service, &gateway.store).await?;
    let found: Vec<_> = rows(&gateway.store)
        .await
        .iter()
        .map(|row| row.key_id)
        .collect();
    assert_eq!(found, [key_id]);
    assert!(service.key_file()?.host.handed_out.contains(&key_id));

    end_retention(&gateway.store, room(1))
        .await
        .ok_or("not ended")?;
    sync_through(link, &places, &gateway.store).await?;
    assert_eq!(
        states(&gateway.store).await,
        [ResidentKeyStateV1::Destroyed]
    );
    assert!(!service.holds(key_id)?);
    // The connection was lost, so another start was made.
    assert!(service.count(is_start) > 1);
    gateway.shutdown().await?;
    Ok(())
}

/// A connection that is lost around any step of a start, an assignment or a
/// destruction loses no key: another start and another try finish it.
#[tokio::test]
async fn a_connection_lost_at_any_step_is_made_good() -> TestResult {
    lost_once(is_begin, Turn::Lost).await?;
    lost_once(is_finish, Turn::Lost).await?;
    lost_once(is_reserve, Turn::Lost).await?;
    // Between the commit of the row and the mark in the key file.
    lost_once(is_hand_out, Turn::Bytes(Vec::new())).await?;
    lost_once(is_hand_out, Turn::Lost).await?;
    lost_once(is_destroy, Turn::Lost).await
}

/// A copy at the second place that the service may not replace closes model
/// rooms while it serves, until a look finds the place ours again.
#[tokio::test]
async fn a_foreign_copy_closes_while_serving() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_on()?;
    let stopped = {
        let serving = serve_beside(&host, service.places())?;
        eventually!(
            "the start never finished",
            serving.gateway.provenance_keys().is_ok()
        );
        service.play(Box::new(|request, _| {
            if is_sync(request) {
                Turn::Say(Answer::State(ResidentChannelStateV1 {
                    second_place: Some(ResidentChannelPlaceV1::NotOurs),
                    ..state_of_service()
                }))
            } else {
                Turn::Serve
            }
        }));
        let closed = Err(Closed::Refused(ResidentStartRefusalV1::CopyNotOurs));
        eventually!(
            "the rooms stayed open",
            serving.gateway.provenance_keys() == closed
        );
        assert_eq!(
            serving.gateway.room_provenance_key(room(1), false).await,
            Err(NoProvenanceKeyV1)
        );
        assert_eq!(service.count(is_reserve), 0);

        service.play(serve_all());
        eventually!(
            "the rooms stayed closed",
            serving.gateway.provenance_keys().is_ok()
        );
        assert!(serving
            .gateway
            .room_provenance_key(room(1), false)
            .await
            .is_ok());
        // One connection served all of this.
        assert_eq!(service.count(is_start), 1);
        serving.stop().await
    };
    stopped?;
    Ok(())
}

/// A host without the service, and one whose provenance keys were never
/// switched on, serve as before and have no provenance key.
#[tokio::test]
async fn a_host_without_provenance_keys_serves() -> TestResult {
    let host = Host::switched_off()?;
    let service = Service::switched_off()?;
    let absent = InferencePlacesV1 {
        socket: host.other.path().join("nothing/keys.sock"),
        ..service.places()
    };
    let unheard = InferencePlacesV1 {
        socket: service.run.path().join("other.sock"),
        ..service.places()
    };
    for (places, closed) in [
        (absent, Closed::Away),
        (unheard, Closed::Away),
        (InferencePlacesV1::default(), Closed::Away),
        (service.places(), Closed::NotSwitchedOn),
    ] {
        let stopped = {
            let serving = serve_beside(&host, places)?;
            eventually!(
                "another state",
                serving.gateway.provenance_keys() == Err(closed)
            );
            assert_eq!(
                serving.gateway.room_provenance_key(room(1), false).await,
                Err(NoProvenanceKeyV1)
            );
            assert_eq!(serving.status_of("/health").await?, StatusCode::OK);
            serving.stop().await
        };
        stopped?;
    }
    let bare = Gateway::new(Box::new(MemoryStore::default()));
    assert_eq!(bare.provenance_keys(), Err(Closed::Away));
    assert_eq!(
        bare.room_provenance_key(room(1), false).await,
        Err(NoProvenanceKeyV1)
    );
    drop(bare);
    Ok(())
}

/// The socket's directory has to be the service's own, and so has the process
/// that listens there.
#[tokio::test]
async fn another_users_socket_is_not_trusted() -> TestResult {
    let service = Service::switched_on()?;
    let uid = rustix::process::geteuid().as_raw();
    let places = service.places();
    assert_eq!(places.owner(), Ok(uid));

    let listening = LinkV1::connect(&places.socket, uid + 1, WAIT).await;
    assert_eq!(listening.err(), Some(Closed::Distrusted));
    assert!(service.asked().is_empty());

    for mode in [0o770, 0o752] {
        fs::set_permissions(service.run.path(), Permissions::from_mode(mode))?;
        assert_eq!(places.owner(), Err(Closed::Distrusted), "{mode:o}");
    }
    fs::set_permissions(service.run.path(), Permissions::from_mode(0o750))?;

    let file = service.state.path().join("file");
    fs::write(&file, b"")?;
    fs::set_permissions(&file, Permissions::from_mode(0o600))?;
    let in_a_file = InferencePlacesV1 {
        socket: file.join("keys.sock"),
        ..service.places()
    };
    assert_eq!(in_a_file.owner(), Err(Closed::Distrusted));

    fs::write(
        &places.users,
        format!("pigloros-inference:x:{}:7::/:/bin/false\n", uid + 1),
    )?;
    assert_eq!(places.owner(), Err(Closed::Distrusted));
    fs::write(&places.users, "pigloros:x:7:7::/:/bin/false\n")?;
    assert_eq!(places.owner(), Err(Closed::Away));
    Ok(())
}

#[test]
fn a_user_is_found_by_its_whole_name() {
    let table = "a:x:1:9::/:/\nab:x:2:9::/:/\nbroken\nword:x:seven:9::/:/\n";
    for (user, id) in [
        ("a", Some(1)),
        ("ab", Some(2)),
        ("b", None),
        ("broken", None),
        ("word", None),
    ] {
        assert_eq!(user_id(table, user), id, "{user}");
    }
}

/// An answer that doesn't belong to its question ends the connection, at every
/// step.
#[tokio::test]
async fn an_answer_to_another_question_ends_the_connection() -> TestResult {
    let host = Host::switched_off()?;
    let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    let of_start: [fn(&Request) -> bool; 4] = [
        |request| matches!(request, Request::Hello),
        is_start,
        is_begin,
        |request| matches!(request, Request::Finish),
    ];
    for met in of_start {
        let service = Service::switched_on()?;
        service.play(once(met, Turn::Say(Answer::DoesNotFit)));
        let started = LinkV1::start(&service.places(), &gateway.store).await;
        assert_eq!(started.err(), Some(Closed::Away));
        assert_eq!(service.count(met), 1);
    }

    // The store notes only one service's key file as the last one.
    let service = Service::switched_on()?;
    let started = LinkV1::start(&service.places(), &gateway.store).await;
    let mut link = started?;
    let wrong = || Turn::Say(Answer::Missing);
    let lost = Some(Closed::Away);
    service.play(once(is_sync, wrong()));
    assert_eq!(link.sync(&gateway.store).await.err(), lost);
    service.play(once(is_reserve, wrong()));
    assert_eq!(
        link.assign(&gateway.store, room(1), false).await.err(),
        lost
    );
    service.play(once(is_hand_out, wrong()));
    assert_eq!(
        link.assign(&gateway.store, room(1), false).await.err(),
        lost
    );
    end_retention(&gateway.store, room(1))
        .await
        .ok_or("not ended")?;
    service.play(once(is_release, wrong()));
    assert_eq!(
        link.assign(&gateway.store, room(1), false).await.err(),
        lost
    );
    service.play(once(is_destroy, wrong()));
    assert_eq!(link.sync(&gateway.store).await.err(), lost);
    assert_eq!(
        states(&gateway.store).await,
        [ResidentKeyStateV1::DestructionPending]
    );
    drop(link);
    gateway.shutdown().await?;
    drop(gateway);
    Ok(())
}

/// A frame that is too long, one that says nothing known, one that is cut
/// short, and no answer in time each end the connection.
#[tokio::test]
async fn an_unreadable_or_late_answer_ends_the_connection() -> TestResult {
    let host = Host::switched_off()?;
    let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    let hello = Answer::Hello { holder: INFERENCE }.to_bytes()?;
    let mut another_version = hello.clone();
    // After the array's head, the magic's head and its 4 bytes.
    another_version[6] += 1;
    let whole = resident_channel_frame_v1(&hello)?;
    for bytes in [
        vec![0xff; 8],
        resident_channel_frame_v1(&another_version)?,
        whole[..whole.len() - 1].to_vec(),
        whole[..3].to_vec(),
    ] {
        let service = Service::switched_on()?;
        service.play(once(|_| true, Turn::Bytes(bytes)));
        let started = LinkV1::start(&service.places(), &gateway.store).await;
        assert_eq!(started.err(), Some(Closed::Away));
        assert_eq!(service.asked(), [Request::Hello]);
    }
    let service = Service::switched_on()?;
    service.play(once(|_| true, Turn::Silent));
    let places = InferencePlacesV1 {
        answer_limit: TICK,
        ..service.places()
    };
    let started = tokio::time::timeout(WAIT, LinkV1::start(&places, &gateway.store)).await?;
    assert_eq!(started.err(), Some(Closed::Away));
    gateway.shutdown().await?;
    Ok(())
}

/// A plan for a key file that changed since is made again from a new start,
/// three times at most.
#[tokio::test]
async fn a_stale_plan_is_made_again() -> TestResult {
    let host = Host::switched_off()?;
    let (gateway, _, _) = host.composed(ResidentPlaceRunnerV1::default())?;
    let service = Service::switched_on()?;
    for (stale, finished, starts) in [(3, false, 3), (2, true, 6)] {
        let mut left = stale;
        service.play(Box::new(move |request, _| {
            if is_begin(request) && left > 0 {
                left -= 1;
                Turn::Say(Answer::Stale)
            } else {
                Turn::Serve
            }
        }));
        let started = LinkV1::start(&service.places(), &gateway.store).await;
        assert_eq!(started.is_ok(), finished);
        drop(started);
        assert_eq!(service.count(is_start), starts);
        assert_eq!(
            service.count(|request| matches!(request, Request::Hello)),
            starts / 3
        );
    }
    gateway.shutdown().await?;
    Ok(())
}

#[test]
fn the_debug_form_says_nothing_of_the_keys() {
    let keys = InferenceKeysV1::new(InferencePlacesV1::default());
    assert_eq!(format!("{keys:?}"), "InferenceKeysV1 { .. }");
}

#[test]
fn the_pauses_double_up_to_a_minute() {
    let places = InferencePlacesV1::default();
    let mut pause = places.first_pause;
    let mut pauses = Vec::new();
    for _ in 0..8 {
        pauses.push(pause.as_secs());
        pause = places.next_pause(pause);
    }
    assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 60, 60]);
}

/// Each reason is said once, and without anything of a room or a key.
#[test]
fn a_new_reason_is_said_once() {
    let ready = Ok(state_of_service());
    let away = Err(Closed::Away);
    let refused = Err(Closed::Refused(ResidentStartRefusalV1::KeysLost(2)));
    assert_eq!(news(away, away), None);
    assert_eq!(news(away, ready), None);
    assert_eq!(
        news(ready, away).as_deref(),
        Some("piglor-gateway provenance keys: the inference service is away")
    );
    assert_eq!(
        news(away, refused).as_deref(),
        Some(
            "piglor-gateway provenance keys: 2 active resident keys are lost; \
             the inference service's status says what to do"
        )
    );
}

#[test]
fn the_second_place_and_the_refusals_keep_their_meaning() {
    for (said, meant) in [
        (ResidentChannelPlaceV1::Away, ResidentPlaceAnswerV1::Away),
        (
            ResidentChannelPlaceV1::NotOurs,
            ResidentPlaceAnswerV1::NotOurs,
        ),
        (
            ResidentChannelPlaceV1::Empty { writable: true },
            ResidentPlaceAnswerV1::Empty { writable: true },
        ),
        (
            ResidentChannelPlaceV1::Confirmed { writable: false },
            ResidentPlaceAnswerV1::Confirmed { writable: false },
        ),
        (
            ResidentChannelPlaceV1::Replaceable { writable: true },
            ResidentPlaceAnswerV1::Replaceable { writable: true },
        ),
    ] {
        assert_eq!(wire::place(said), meant);
    }
    let two = NonZeroU64::MIN.saturating_add(1);
    for (found, told) in [
        (
            ResidentStartRefusalV1::ResidentStoreDamaged,
            ResidentChannelRefusalV1::StoreDamaged,
        ),
        (
            ResidentStartRefusalV1::KeyFileLostOrOld,
            ResidentChannelRefusalV1::KeyFileLostOrOld,
        ),
        (
            ResidentStartRefusalV1::CopyNotOurs,
            ResidentChannelRefusalV1::CopyNotOurs,
        ),
        (
            ResidentStartRefusalV1::DatabaseTooOld,
            ResidentChannelRefusalV1::DatabaseTooOld,
        ),
        (
            ResidentStartRefusalV1::UnknownHandedOutKeys(2),
            ResidentChannelRefusalV1::UnknownHandedOutKeys(two),
        ),
        (
            ResidentStartRefusalV1::KeysLost(2),
            ResidentChannelRefusalV1::KeysLost(two),
        ),
    ] {
        assert_eq!(wire::refusal(found), told);
    }
}

/// The facts of a key file come back from the message as they were.
#[test]
fn the_facts_of_a_key_file_cross_unchanged() {
    let logged = |number, held| ResidentLogFactV1 {
        entry: ResidentLogEntryV1 {
            number,
            time: WallTime::from_micros(number),
            deletion: retention(room(1), [9; 16]),
        },
        held,
    };
    let facts = ResidentFileFactsV1 {
        holder: INFERENCE,
        file_id: [5; 16],
        number: 9,
        dropped_through: 1,
        just_restored: true,
        keys: vec![ResidentKeyFactV1 {
            key_id: [6; 16],
            role: ResidentRoleV1::Provenance,
            handed_out: true,
            kept_out_of_copy: false,
        }],
        log: vec![logged(3, true), logged(4, true), logged(7, false)],
        confirmed_number: Some(4),
        stands_in: false,
        backup: true,
    };
    assert_eq!(wire::file_facts(said(facts.clone())), facts);
}
