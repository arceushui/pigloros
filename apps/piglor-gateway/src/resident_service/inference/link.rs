//! One connection with the inference service: its start, and what is asked
//! after it. An error ends the connection, and what it left open is settled by
//! the next start.

use std::collections::BTreeSet;
use std::future::poll_fn;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use pos_core::{
    EntityId, ResidentDestructionReasonV1, ResidentFileNoteV1, ResidentHolderV1,
    ResidentKeyAssignmentV1, ResidentKeyRowV1, ResidentKeyStateV1, ResidentKeyStoreErrorV1,
    ResidentKeyStorePortV1, ResidentNotedFileV1, ResidentRetentionEndV1, ResidentStartQueryV1,
};
use pos_crypto::resident::channel::{
    resident_channel_frame_length_v1, resident_channel_frame_v1, ResidentChannelAnswerV1 as Answer,
    ResidentChannelRequestV1 as Request, ResidentChannelStateV1, ResidentInferenceFactsV1,
};
use pos_crypto::resident::key_file::ResidentDeletionV1;
use pos_resident_keys::{
    check_start, resident_start_query, ResidentFileStateV1, ResidentStartLeftV1,
    ResidentStartPlanV1,
};
use tokio::io::{AsyncRead as _, AsyncWrite as _, ReadBuf};
use tokio::net::UnixStream;

use super::{wire, InferencePlacesV1, ProvenanceClosedV1};
use crate::executor::StoreExecutor;
use crate::resident_service::start::{announce, left_line};
use crate::resident_service::task::{in_executor, number_noted_for};

const INFERENCE: ResidentHolderV1 = ResidentHolderV1::Inference;

/// How often a start is made on one connection while the key file changes
/// under its plan.
const START_TRIES: u32 = 3;

type Result<T> = std::result::Result<T, ProvenanceClosedV1>;

pub(crate) struct LinkV1 {
    stream: UnixStream,
    /// How long one answer may take.
    limit: Duration,
    /// The key file of the finished start.
    file_id: [u8; 16],
    /// The keys whose handing out this connection has confirmed.
    handed_out: BTreeSet<[u8; 16]>,
}

/// Run `step` away from the async threads, since a document can be as long as
/// a key file. None if it didn't finish.
async fn aside<T: Send + 'static>(step: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(step).await.ok()
}

/// Note the service's key file in the store. What fails here is due again at
/// the next sync.
async fn note_file(store: &StoreExecutor, file: ResidentNotedFileV1) {
    let note = ResidentFileNoteV1 {
        file,
        logged_erasures: Vec::new(),
        logged_grants: Vec::new(),
    };
    in_executor(store, move |rows| {
        rows.note_resident_key_file(INFERENCE, &note)
    })
    .await;
}

/// The rows of the active provenance keys, none if the store didn't answer.
async fn active_keys(store: &StoreExecutor) -> Option<Vec<ResidentKeyRowV1>> {
    in_executor(store, |rows| {
        rows.resident_keys(INFERENCE, ResidentKeyStateV1::Active)
    })
    .await
}

fn key_of(rows: &[ResidentKeyRowV1], room: EntityId) -> Option<[u8; 16]> {
    rows.iter()
        .find(|row| row.assignment.room() == Some(room))
        .map(|row| row.key_id)
}

/// Commit the row of a reserved key. False if the store refused it or the
/// outcome is unknown.
async fn commit(
    store: &StoreExecutor,
    key_id: [u8; 16],
    room: EntityId,
    kept_out_of_copy: bool,
) -> bool {
    let assignment = ResidentKeyAssignmentV1::Provenance { room };
    in_executor(store, move |rows| {
        rows.resident_highest_time().and_then(|highest| {
            rows.assign_resident_key(key_id, assignment, kept_out_of_copy, highest)
        })
    })
    .await
    .is_some()
}

/// The ended retentions that still have a key to destroy, each with those keys
/// alone.
fn pending_ends(
    rows: &mut dyn ResidentKeyStorePortV1,
) -> std::result::Result<Vec<ResidentRetentionEndV1>, ResidentKeyStoreErrorV1> {
    let pending = rows.resident_keys(INFERENCE, ResidentKeyStateV1::DestructionPending)?;
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let facts = rows.resident_start_facts(&ResidentStartQueryV1 {
        holder: INFERENCE,
        log_grants: Vec::new(),
        principal_grant: None,
    })?;
    Ok(facts
        .retentions
        .into_iter()
        .map(|ending| {
            let reason = Some(ResidentDestructionReasonV1::RetentionEnding(ending.room));
            ResidentRetentionEndV1 {
                keys: pending
                    .iter()
                    .filter(|row| row.reason == reason)
                    .map(|row| row.key_id)
                    .collect(),
                ..ending
            }
        })
        .filter(|ending| !ending.keys.is_empty())
        .collect())
}

impl LinkV1 {
    /// Connect with the service and run its start.
    pub(crate) async fn start(places: &InferencePlacesV1, store: &StoreExecutor) -> Result<Self> {
        let uid = places.owner()?;
        let mut link = Self::connect(&places.socket, uid, places.answer_limit).await?;
        for _ in 0..START_TRIES {
            if link.started(store).await? {
                return Ok(link);
            }
        }
        Err(ProvenanceClosedV1::Away)
    }

    /// Connect, if the process that listens runs as `uid`.
    pub(crate) async fn connect(socket: &Path, uid: u32, limit: Duration) -> Result<Self> {
        let stream = UnixStream::connect(socket)
            .await
            .or(Err(ProvenanceClosedV1::Away))?;
        let trusted = stream.peer_cred().is_ok_and(|peer| peer.uid() == uid);
        if !trusted {
            return Err(ProvenanceClosedV1::Distrusted);
        }
        let mut link = Self {
            stream,
            limit,
            file_id: [0; 16],
            handed_out: BTreeSet::new(),
        };
        // The reader refuses another holder and another version.
        let answer = link.ask(Request::Hello).await?;
        match answer {
            Answer::Hello { .. } => Ok(link),
            _ => Err(ProvenanceClosedV1::Away),
        }
    }

    async fn send(&mut self, request: Request) -> Option<()> {
        let frame = aside(move || {
            request
                .to_bytes()
                .and_then(|document| resident_channel_frame_v1(&document))
                .ok()
        })
        .await
        .flatten()?;
        let mut rest = frame.as_slice();
        while !rest.is_empty() {
            let written = poll_fn(|context| Pin::new(&mut self.stream).poll_write(context, rest))
                .await
                .ok()?;
            rest = rest.get(written..)?;
        }
        Some(())
    }

    /// The next `length` bytes. None if the connection ends first.
    async fn received(&mut self, length: usize) -> Option<Vec<u8>> {
        let mut bytes = vec![0; length];
        let mut buffer = ReadBuf::new(&mut bytes);
        while buffer.remaining() > 0 {
            let room = buffer.remaining();
            poll_fn(|context| Pin::new(&mut self.stream).poll_read(context, &mut buffer))
                .await
                .ok()?;
            if buffer.remaining() == room {
                return None;
            }
        }
        Some(bytes)
    }

    async fn answer(&mut self) -> Option<Answer> {
        let prefix: [u8; 4] = self.received(4).await?.try_into().ok()?;
        let length = resident_channel_frame_length_v1(prefix).ok()?;
        let document = self.received(length).await?;
        aside(move || Answer::from_bytes(&document).ok())
            .await
            .flatten()
    }

    async fn exchange(&mut self, request: Request) -> Option<Answer> {
        self.send(request).await?;
        self.answer().await
    }

    /// Ask one question. No answer in time, or none that can be read, ends the
    /// connection.
    async fn ask(&mut self, request: Request) -> Result<Answer> {
        let limit = self.limit;
        tokio::time::timeout(limit, self.exchange(request))
            .await
            .ok()
            .flatten()
            .ok_or(ProvenanceClosedV1::Away)
    }

    /// Ask for something that is only done or not.
    async fn done(&mut self, request: Request) -> Result<()> {
        let answer = self.ask(request).await?;
        match answer {
            Answer::Done => Ok(()),
            _ => Err(ProvenanceClosedV1::Away),
        }
    }

    /// The plan that the start check makes. The service is told of a refusal.
    async fn plan(&mut self, store: &StoreExecutor) -> Result<ResidentStartPlanV1> {
        let (file, second_place) = match self.ask(Request::Start).await? {
            Answer::Missing => (ResidentFileStateV1::Missing, None),
            Answer::Unreadable => (ResidentFileStateV1::Unreadable, None),
            Answer::Read { file, second_place } => (
                ResidentFileStateV1::Read(wire::file_facts(file)),
                second_place.map(wire::place),
            ),
            _ => return Err(ProvenanceClosedV1::Away),
        };
        let query = resident_start_query(INFERENCE, &file, None);
        let stored = in_executor(store, move |rows| rows.resident_start_facts(&query))
            .await
            .ok_or(ProvenanceClosedV1::Away)?;
        let checked = aside(move || {
            let facts = ResidentInferenceFactsV1::of(&stored).into_start_facts();
            check_start(INFERENCE, &file, second_place, &facts)
        })
        .await
        .ok_or(ProvenanceClosedV1::Away)?;
        match checked {
            Ok(plan) => plan.ok_or(ProvenanceClosedV1::NotSwitchedOn),
            Err(refusal) => {
                let told = self.send(Request::Refused(wire::refusal(refusal)));
                tokio::time::timeout(Duration::from_secs(1), told)
                    .await
                    .ok();
                Err(ProvenanceClosedV1::Refused(refusal))
            }
        }
    }

    /// Run the start check and its steps: the key file, the store and the key
    /// file again. False if the key file changed under the plan.
    async fn started(&mut self, store: &StoreExecutor) -> Result<bool> {
        let plan = self.plan(store).await?;
        let begin = Request::Begin(wire::file_plan(&plan.file));
        let left = match self.ask(begin).await? {
            Answer::Begun { left } => ResidentStartLeftV1::of(left),
            Answer::Stale => return Ok(false),
            _ => return Err(ProvenanceClosedV1::Away),
        };
        announce(&mut io::stderr().lock(), left_line(&left));
        let actions = plan.without_kept_keys(&left.keys).store;
        in_executor(store, move |rows| rows.apply_resident_start(&actions))
            .await
            .ok_or(ProvenanceClosedV1::Away)?;
        let Answer::Finished { note } = self.ask(Request::Finish).await? else {
            return Err(ProvenanceClosedV1::Away);
        };
        self.file_id = note.file_id;
        note_file(store, note).await;
        Ok(true)
    }

    /// Destroy the keys that the store has pending, then ask how the keys
    /// stand and note what is due.
    pub(crate) async fn sync(&mut self, store: &StoreExecutor) -> Result<ResidentChannelStateV1> {
        self.destroy_pending(store).await?;
        let files = in_executor(store, |rows| rows.resident_key_files(INFERENCE))
            .await
            .unwrap_or_default();
        let noted = number_noted_for(&files, self.file_id);
        let Answer::State(state) = self.ask(Request::Sync { noted }).await? else {
            return Err(ProvenanceClosedV1::Away);
        };
        if let Some(note) = state.note {
            note_file(store, note).await;
        }
        Ok(state)
    }

    /// A deletion that doesn't fit the key file leaves its rows pending, and
    /// is asked for again at the next sync.
    async fn destroy_pending(&mut self, store: &StoreExecutor) -> Result<()> {
        let pending = in_executor(store, pending_ends).await.unwrap_or_default();
        for ResidentRetentionEndV1 { room, time, keys } in pending {
            let deletion = ResidentDeletionV1::RetentionEnded {
                room,
                key_ids: keys.clone(),
            };
            let note = match self.ask(Request::Destroy { deletion, time }).await? {
                Answer::Destroyed { note } => note,
                Answer::DoesNotFit => continue,
                _ => return Err(ProvenanceClosedV1::Away),
            };
            in_executor(store, move |rows| {
                keys.iter()
                    .try_for_each(|key_id| rows.finish_resident_key_destruction(*key_id))
            })
            .await;
            if let Some(note) = note {
                note_file(store, note).await;
            }
        }
        Ok(())
    }

    /// The key of the room's active row, or else one that is assigned now.
    /// None if there is no key to give.
    pub(crate) async fn assign(
        &mut self,
        store: &StoreExecutor,
        room: EntityId,
        kept_out_of_copy: bool,
    ) -> Result<Option<[u8; 16]>> {
        let Some(active) = active_keys(store).await else {
            return Ok(None);
        };
        if let Some(key_id) = key_of(&active, room) {
            return self.hand_out(key_id).await.map(Some);
        }
        let Answer::Reserved { key_id: reserved } =
            self.ask(Request::Reserve { kept_out_of_copy }).await?
        else {
            return Err(ProvenanceClosedV1::Away);
        };
        let Some(key_id) = reserved else {
            return Ok(None);
        };
        if commit(store, key_id, room, kept_out_of_copy).await {
            return self.hand_out(key_id).await.map(Some);
        }
        self.take_stored(store, room, key_id).await
    }

    /// After a commit that failed or whose outcome is unknown: release the
    /// spare key unless the store may hold its row, and take the key of the
    /// room's row if there is one now.
    async fn take_stored(
        &mut self,
        store: &StoreExecutor,
        room: EntityId,
        spare: [u8; 16],
    ) -> Result<Option<[u8; 16]>> {
        let row = in_executor(store, move |rows| rows.resident_key(spare)).await;
        if matches!(row, Some(None)) {
            self.done(Request::Release { key_id: spare }).await?;
        }
        let active = active_keys(store).await.unwrap_or_default();
        let Some(key_id) = key_of(&active, room) else {
            return Ok(None);
        };
        self.hand_out(key_id).await.map(Some)
    }

    /// Have the key of a committed row marked as handed out, once on each
    /// connection, before anyone uses it.
    async fn hand_out(&mut self, key_id: [u8; 16]) -> Result<[u8; 16]> {
        if self.handed_out.contains(&key_id) {
            return Ok(key_id);
        }
        self.done(Request::HandOut { key_id }).await?;
        self.handed_out.insert(key_id);
        Ok(key_id)
    }
}
