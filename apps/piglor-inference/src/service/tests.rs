//! The service over real sockets, with real key files and a second place on
//! another file system.

use std::error::Error;
use std::fs::{self, Permissions};
use std::io::Read as _;
use std::num::NonZeroU64;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::mpsc::{channel, sync_channel, Receiver};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use pos_core::{EntityId, Hash, ResidentHolderV1, WallTime};
use pos_crypto::resident::channel::{
    resident_channel_frame_length_v1, resident_channel_frame_v1, ResidentChannelAnswerV1 as Answer,
    ResidentChannelFilePlanV1, ResidentChannelFileV1, ResidentChannelPlaceV1,
    ResidentChannelRefusalV1, ResidentChannelRequestV1 as Request, ResidentChannelStateV1,
};
use pos_crypto::resident::key_file::{ResidentDeletionV1, ResidentKeyFileV1};
use pos_crypto::resident::keys::{
    ResidentKeyV1, ResidentRecoveryKeyV1, ResidentRecoveryPublicKeyV1,
};
use pos_resident_keys::{
    ResidentFileActionsV1, ResidentFilePlanV1, ResidentKeyHolder, ResidentPlaceAnswerV1,
};
use rustix::process::geteuid;
use tempfile::TempDir;
use ulid::Ulid;

use super::connection::use_keys;
use super::*;
use crate::jobs::PlaceJobV1;
use crate::socket::{bind, write_answer};
use crate::status::NOT_OURS_HOLD;
use crate::wire;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const WAIT: Duration = Duration::from_mins(1);
const TICK: Duration = Duration::from_millis(20);
const TIME: WallTime = WallTime::from_micros(1_800_000_000_000_000);
const EMPTY: ResidentChannelPlaceV1 = ResidentChannelPlaceV1::Empty { writable: true };

fn directory(parent: &str, mode: u32) -> io::Result<TempDir> {
    let directory = tempfile::tempdir_in(parent)?;
    fs::set_permissions(directory.path(), Permissions::from_mode(mode))?;
    Ok(directory)
}

fn file_key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new([0xc1; 32])
}

fn recovery() -> TestResult<ResidentRecoveryPublicKeyV1> {
    let mut bytes = [7; 32];
    bytes[0] = 8;
    bytes[31] = 0x40;
    Ok(ResidentRecoveryKeyV1::from_bytes(bytes)?.public_key())
}

fn retention(key_ids: Vec<[u8; 16]>) -> ResidentDeletionV1 {
    ResidentDeletionV1::RetentionEnded {
        room: EntityId::from_ulid(Ulid::from_bytes([0x55; 16])),
        key_ids,
    }
}

const fn sync(noted: Option<NonZeroU64>) -> Request {
    Request::Sync { noted }
}

const RESERVE: Request = Request::Reserve {
    kept_out_of_copy: false,
};

/// Waits until something holds, for at most a minute.
fn eventually(what: &str, mut met: impl FnMut() -> TestResult<bool>) -> TestResult {
    let deadline = Instant::now() + WAIT;
    while !met()? {
        if Instant::now() > deadline {
            return Err(what.into());
        }
        thread::sleep(TICK);
    }
    Ok(())
}

/// A log that a test can read.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn text(&self) -> String {
        let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

struct Host {
    state: TempDir,
    gateway: TempDir,
    run: TempDir,
    place: TempDir,
    log: Log,
}

impl Host {
    /// A host without a key file.
    fn new() -> TestResult<Self> {
        let temporary = std::env::temp_dir();
        let temporary = temporary.to_str().ok_or("a path that isn't UTF-8")?;
        Ok(Self {
            state: directory(temporary, 0o700)?,
            gateway: directory(temporary, 0o700)?,
            run: directory(temporary, 0o750)?,
            place: directory("/dev/shm", 0o700)?,
            log: Log::default(),
        })
    }

    /// A host with a key file that has no backup.
    fn switched_on() -> TestResult<Self> {
        let host = Self::new()?;
        ResidentKeyHolder::create(host.service().config(), file_key(), None)?;
        Ok(host)
    }

    /// A host with a backup and a second place that is set up.
    fn backed_up() -> TestResult<Self> {
        let host = Self::new()?;
        let config = host.service().config();
        let mut holder = ResidentKeyHolder::create(config, file_key(), Some(recovery()?))?;
        let set_up = holder.begin_add_place(WallTime::now(), &[])?.run();
        holder.add_second_place(&set_up, &[])?;
        drop(holder);
        Ok(host)
    }

    fn service(&self) -> ServiceV1 {
        ServiceV1::new(SettingsV1 {
            state_directory: self.state.path().to_path_buf(),
            gateway_state_directory: self.gateway.path().to_path_buf(),
            second_place: Some(self.place.path().to_path_buf()),
            status_file: self.run.path().join("keys.status.v1"),
            gateway_uid: geteuid().as_raw(),
            file_key: Some(file_key()),
            log: Box::new(self.log.clone()),
        })
    }

    fn socket(&self) -> PathBuf {
        self.run.path().join("keys.sock")
    }

    fn key_file(&self) -> PathBuf {
        self.state.path().join("provenance-keys.v1")
    }

    /// Serves until the test process ends.
    fn serve_with(&self, mut service: ServiceV1) -> TestResult {
        let listener = bind(&self.socket())?;
        thread::spawn(move || service.serve(&listener));
        Ok(())
    }

    fn serve(&self) -> TestResult {
        self.serve_with(self.service())
    }

    /// Serves with jobs at the second place that only the test runs.
    fn serve_hanging(&self, start_limit: Duration) -> TestResult<Receiver<PlaceJobV1>> {
        let (jobs, sent) = channel();
        let mut service = self.service();
        service.jobs.run = Box::new(move |job| drop(jobs.send(job)));
        service.jobs.start_limit = start_limit;
        self.serve_with(service)?;
        Ok(sent)
    }

    fn connect(&self) -> TestResult<Client> {
        let stream = UnixStream::connect(self.socket())?;
        stream.set_read_timeout(Some(WAIT))?;
        Ok(Client(stream))
    }

    /// The status once every earlier connection has ended.
    fn status(&self) -> TestResult<String> {
        let mut client = self.connect()?;
        client.hello()?;
        Ok(fs::read_to_string(self.run.path().join("keys.status.v1"))?)
    }

    fn require_status(&self, line: &str) -> TestResult {
        let status = self.status()?;
        assert!(
            status.lines().any(|found| found == line),
            "{line}: {status}"
        );
        Ok(())
    }

    /// Puts a directory where the key file is, so that the next write leaves
    /// it unknown what is there.
    fn break_key_file(&self) -> TestResult {
        fs::remove_file(self.key_file())?;
        fs::create_dir(self.key_file())?;
        Ok(())
    }
}

struct Client(UnixStream);

impl Client {
    fn send(&mut self, request: &Request) -> TestResult {
        let frame = resident_channel_frame_v1(&request.to_bytes()?)?;
        self.0.write_all(&frame)?;
        Ok(())
    }

    fn answer(&mut self) -> TestResult<Answer> {
        let mut prefix = [0; 4];
        self.0.read_exact(&mut prefix)?;
        let mut document = vec![0; resident_channel_frame_length_v1(prefix)?];
        self.0.read_exact(&mut document)?;
        Ok(Answer::from_bytes(&document)?)
    }

    fn ask(&mut self, request: &Request) -> TestResult<Answer> {
        self.send(request)?;
        self.answer()
    }

    fn hello(&mut self) -> TestResult {
        let holder = ResidentHolderV1::Inference;
        assert_eq!(self.ask(&Request::Hello)?, Answer::Hello { holder });
        Ok(())
    }

    /// The service sends nothing more and closes the connection.
    fn closed(mut self) {
        let read = self.0.read(&mut [0; 1]);
        let closed = match &read {
            Ok(count) => *count == 0,
            Err(error) => error.kind() == io::ErrorKind::ConnectionReset,
        };
        assert!(closed, "{read:?}");
    }

    fn file(&mut self) -> TestResult<(ResidentChannelFileV1, Option<ResidentChannelPlaceV1>)> {
        match self.answer()? {
            Answer::Read { file, second_place } => Ok((file, second_place)),
            other => Err(format!("{other:?}").into()),
        }
    }

    fn start(&mut self) -> TestResult<(ResidentChannelFileV1, Option<ResidentChannelPlaceV1>)> {
        self.send(&Request::Start)?;
        self.file()
    }

    /// Ends a start of `file` in which the store asks for nothing.
    fn finish(&mut self, file: &ResidentChannelFileV1) -> TestResult<Option<NonZeroU64>> {
        let begun = self.ask(&Request::Begin(plan(file)))?;
        assert_eq!(begun, Answer::Begun { left: Vec::new() });
        match self.ask(&Request::Finish)? {
            Answer::Finished { note } if note.file_id == file.file_id => Ok(note.number),
            other => Err(format!("{other:?}").into()),
        }
    }

    fn started(&mut self) -> TestResult<Option<NonZeroU64>> {
        let (file, _) = self.start()?;
        self.finish(&file)
    }

    fn state(&mut self, noted: Option<NonZeroU64>) -> TestResult<ResidentChannelStateV1> {
        match self.ask(&sync(noted))? {
            Answer::State(state) => Ok(state),
            other => Err(format!("{other:?}").into()),
        }
    }

    fn reserve(&mut self, kept_out_of_copy: bool) -> TestResult<[u8; 16]> {
        match self.ask(&Request::Reserve { kept_out_of_copy })? {
            Answer::Reserved { key_id: Some(id) } => Ok(id),
            other => Err(format!("{other:?}").into()),
        }
    }

    fn copy_is_confirmed(&mut self) -> TestResult {
        eventually("no copy was confirmed", || {
            Ok(self.state(None)?.receipt.is_some())
        })
    }
}

fn plan(file: &ResidentChannelFileV1) -> ResidentChannelFilePlanV1 {
    ResidentChannelFilePlanV1 {
        file_id: file.file_id,
        number: file.number,
        log: Vec::new(),
        destroy: Vec::new(),
        mark: Vec::new(),
    }
}

#[test]
fn a_host_without_a_key_file_says_so() -> TestResult {
    let host = Host::new()?;
    let mut service = host.service();
    service.settings.file_key = None;
    host.serve_with(service)?;
    let mut client = host.connect()?;
    client.hello()?;
    assert_eq!(client.ask(&Request::Start)?, Answer::Missing);
    client.send(&Request::Finish)?;
    client.closed();
    host.require_status("Trouble: a message came out of turn")
}

#[test]
fn a_key_file_that_cannot_be_opened_is_unreadable_or_lacks_its_credential() -> TestResult {
    let host = Host::switched_on()?;
    let mut service = host.service();
    service.settings.file_key = Some(Zeroizing::new([1; 32]));
    host.serve_with(service)?;
    assert_eq!(host.connect()?.ask(&Request::Start)?, Answer::Unreadable);

    let host = Host::switched_on()?;
    let mut service = host.service();
    service.settings.file_key = None;
    host.serve_with(service)?;
    let mut client = host.connect()?;
    client.send(&Request::Start)?;
    client.closed();
    let status = host.status()?;
    assert!(status.contains("Trouble: there is a provenance key file, but"));
    Ok(())
}

#[test]
fn keys_are_reserved_handed_out_released_and_destroyed() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    let mut client = host.connect()?;
    let (file, second_place) = client.start()?;
    assert_eq!((file.number, file.stands_in, second_place), (1, true, None));
    assert_eq!(client.finish(&file)?, NonZeroU64::new(1));

    // The keys that were made since are in a file of a higher number.
    let state = client.state(NonZeroU64::new(1))?;
    let note = state.note.ok_or("no note is due")?;
    assert_eq!(
        (note.file_id, note.number),
        (file.file_id, NonZeroU64::new(2))
    );
    let noted = ResidentChannelStateV1 {
        ready: 32,
        note: None,
        receipt: None,
        deletions_not_final: 0,
        backup_proven: false,
        second_place: None,
        full: false,
    };
    assert_eq!(client.state(NonZeroU64::new(2))?, noted);

    let first = client.reserve(false)?;
    assert_ne!(client.reserve(false)?, first);
    let release = Request::Release { key_id: first };
    assert_eq!(client.ask(&release)?, Answer::Done);
    assert_eq!(client.reserve(false)?, first);
    let hand_out = Request::HandOut { key_id: first };
    assert_eq!(client.ask(&hand_out)?, Answer::Done);
    assert_eq!(client.ask(&hand_out)?, Answer::Done);
    let kept_out = client.reserve(true)?;
    let hand_out = Request::HandOut { key_id: kept_out };
    assert_eq!(client.ask(&hand_out)?, Answer::Done);

    let destroy = Request::Destroy {
        deletion: retention(vec![first]),
        time: TIME,
    };
    for _ in 0..2 {
        let Answer::Destroyed { note: Some(note) } = client.ask(&destroy)? else {
            return Err("the deletion isn't final".into());
        };
        assert_eq!(note.number, NonZeroU64::new(3));
    }
    drop(client);

    let (file, _) = host.connect()?.start()?;
    assert_eq!(file.keys.len(), 32);
    assert!(file.keys.iter().all(|key| key.key_id != first));
    for key in &file.keys {
        let is_kept = key.key_id == kept_out;
        assert_eq!((key.handed_out, key.kept_out_of_copy), (is_kept, is_kept));
    }
    assert_eq!((file.log.len(), file.held_numbers), (1, vec![3]));
    Ok(())
}

/// Whether any 32 bytes of `bytes`, as they are or as hex digits, are the
/// material of one of the keys with these digests.
fn holds_a_key(bytes: &[u8], digests: &[Hash]) -> TestResult<bool> {
    let from_hex = bytes.windows(64).filter_map(|window| {
        let text = std::str::from_utf8(window).ok()?;
        let mut found = [0; 32];
        for (index, byte) in found.iter_mut().enumerate() {
            let pair = text.get(2 * index..2 * index + 2)?;
            *byte = u8::from_str_radix(pair, 16).ok()?;
        }
        Some(found)
    });
    let as_they_are = bytes
        .windows(32)
        .filter_map(|window| <[u8; 32]>::try_from(window).ok());
    for material in as_they_are.chain(from_hex) {
        let digest = ResidentKeyV1::new([1; 16], material)?.material_digest();
        if digests.contains(&digest) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// No key of the file is in a message, in what the service logs or in its
/// status.
#[test]
fn no_key_leaves_the_service() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    // A first connection makes the keys, so that the next start names them.
    let mut first = host.connect()?;
    first.started()?;
    first.hello()?;
    drop(first);
    let mut client = host.connect()?;
    let mut said = Vec::new();
    let mut ask = |client: &mut Client, request: Request| -> TestResult<Answer> {
        said.extend(request.to_bytes()?);
        let answer = client.ask(&request)?;
        said.extend(answer.to_bytes()?);
        Ok(answer)
    };
    let Answer::Read { file, .. } = ask(&mut client, Request::Start)? else {
        return Err("no file".into());
    };
    assert!(!file.keys.is_empty());
    ask(&mut client, Request::Begin(plan(&file)))?;
    ask(&mut client, Request::Finish)?;
    let mut handed_out = Vec::new();
    for kept_out_of_copy in [false, true] {
        let reserve = Request::Reserve { kept_out_of_copy };
        let Answer::Reserved {
            key_id: Some(key_id),
        } = ask(&mut client, reserve)?
        else {
            return Err("no key".into());
        };
        ask(&mut client, Request::HandOut { key_id })?;
        handed_out.push(key_id);
    }
    ask(&mut client, sync(None))?;

    let bytes = fs::read(host.key_file())?;
    let key_file = ResidentKeyFileV1::open(&bytes, &file_key(), ResidentHolderV1::Inference)?;
    let keys = key_file.shared.keys.iter();
    let keys: Vec<_> = keys.chain(&key_file.host.kept_out_keys).collect();
    assert!(handed_out
        .iter()
        .all(|id| keys.iter().any(|entry| entry.key.id() == *id)));
    let digests: Vec<_> = keys
        .iter()
        .map(|entry| entry.key.material_digest())
        .collect();

    // The status of the started connection, and then of the ended one.
    client.hello()?;
    said.extend(fs::read(host.run.path().join("keys.status.v1"))?);
    ask_for_no_such_key(client)?;
    said.extend(host.status()?.into_bytes());
    said.extend(host.log.text().into_bytes());
    assert!(!holds_a_key(&said, &digests)?);
    Ok(())
}

/// The search finds a key as it is and as hex digits.
#[test]
fn a_key_is_found_where_it_is() -> TestResult {
    let known = [ResidentKeyV1::new([1; 16], [7; 32])?.material_digest()];
    assert!(holds_a_key(&[7; 32], &known)?);
    assert!(holds_a_key("07".repeat(32).as_bytes(), &known)?);
    assert!(!holds_a_key(&[8; 40], &known)?);
    Ok(())
}

/// Ends the connection with a trouble that is logged.
fn ask_for_no_such_key(mut client: Client) -> TestResult {
    client.send(&Request::HandOut { key_id: [9; 16] })?;
    client.closed();
    Ok(())
}

#[test]
fn the_status_is_taken_away_before_a_deletion() -> TestResult {
    let host = Host::switched_on()?;
    let (ours, theirs) = UnixStream::pair()?;
    let mut service = host.service();
    let serving = thread::spawn(move || service.converse(&theirs));
    let mut client = Client(ours);
    client.0.set_read_timeout(Some(WAIT))?;
    client.started()?;
    let key_id = client.reserve(false)?;
    assert_eq!(client.ask(&Request::HandOut { key_id })?, Answer::Done);
    client.hello()?;
    let status = host.run.path().join("keys.status.v1");
    assert!(status.exists());

    // The answer can't be sent, so no status is written after the deletion.
    client.0.shutdown(Shutdown::Read)?;
    client.send(&Request::Destroy {
        deletion: retention(vec![key_id]),
        time: TIME,
    })?;
    let end = serving.join().map_err(|_| "the service panicked")?;
    assert_eq!(end, ConnectionEndV1::NotAnswered);
    assert!(!status.exists());
    Ok(())
}

#[test]
fn a_status_that_cannot_be_written_leaves_none() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    let mut client = host.connect()?;
    client.started()?;
    client.hello()?;
    let status = host.run.path().join("keys.status.v1");
    assert!(status.exists());

    // From here on no status can be written.
    fs::create_dir(host.run.path().join("keys.status.v1.new"))?;
    client.state(None)?;
    client.hello()?;
    assert!(!status.exists());
    Ok(())
}

#[test]
fn a_key_that_is_neither_reserved_nor_handed_out_ends_the_connection() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    let mut client = host.connect()?;
    client.started()?;
    let ready = client.reserve(false)?;
    drop(client);

    // The reservation ended with its connection.
    let mut client = host.connect()?;
    client.started()?;
    client.send(&Request::HandOut { key_id: ready })?;
    client.closed();
    host.require_status("Trouble: no such resident key")
}

#[test]
fn the_plan_of_a_start_is_written_and_a_stale_one_repeats_it() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    let mut client = host.connect()?;
    client.started()?;
    client.state(None)?;
    drop(client);

    let mut client = host.connect()?;
    let (file, _) = client.start()?;
    let [logged, destroyed, marked] = [0, 1, 2].map(|index: usize| file.keys[index].key_id);
    let wanted = ResidentChannelFilePlanV1 {
        log: vec![(retention(vec![logged]), TIME)],
        destroy: vec![destroyed],
        mark: vec![marked],
        ..plan(&file)
    };
    let stale = ResidentChannelFilePlanV1 {
        number: file.number + 1,
        ..wanted.clone()
    };
    assert_eq!(client.ask(&Request::Begin(stale))?, Answer::Stale);
    // The start is repeated on the same connection.
    assert_eq!(client.start()?.0, file);
    let begun = client.ask(&Request::Begin(wanted))?;
    assert_eq!(begun, Answer::Begun { left: Vec::new() });

    let (after, _) = client.start()?;
    assert_eq!(after.number, file.number + 1);
    assert_eq!(after.keys.len(), 30);
    for key in &after.keys {
        assert!(![logged, destroyed].contains(&key.key_id));
        assert_eq!(key.handed_out, key.key_id == marked);
    }
    let entry = after.log.first().ok_or("no entry")?;
    assert_eq!(
        (entry.time, &entry.deletion),
        (TIME, &retention(vec![logged]))
    );
    assert_eq!(after.held_numbers, [entry.number]);
    Ok(())
}

#[test]
fn nothing_but_a_start_is_answered_before_it_is_finished() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    let key_id = [9; 16];
    let destroy = Request::Destroy {
        deletion: retention(vec![key_id]),
        time: TIME,
    };
    let uses = [
        sync(None),
        RESERVE,
        Request::HandOut { key_id },
        Request::Release { key_id },
        destroy,
    ];
    for request in &uses {
        for start in [false, true] {
            let mut client = host.connect()?;
            if start {
                client.start()?;
            }
            client.send(request)?;
            client.closed();
            host.require_status("Trouble: a message came out of turn")?;
        }
    }
    // A finish needs the plan to be written first.
    let mut client = host.connect()?;
    client.start()?;
    client.send(&Request::Finish)?;
    client.closed();
    host.require_status("Trouble: the resident keys aren't started")
}

#[test]
fn a_connection_has_one_start() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    for again in 0..3 {
        let mut client = host.connect()?;
        let (file, _) = client.start()?;
        client.finish(&file)?;
        let request = match again {
            0 => Request::Start,
            1 => Request::Begin(plan(&file)),
            _ => Request::Finish,
        };
        client.send(&request)?;
        client.closed();
        host.require_status("Trouble: a message came out of turn")?;
    }
    Ok(())
}

#[test]
fn the_status_names_the_last_refusal_until_a_start_is_finished() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    let three = NonZeroU64::new(3).ok_or("zero")?;
    let refusals = [
        (ResidentChannelRefusalV1::StoreDamaged, "the database lacks"),
        (
            ResidentChannelRefusalV1::DatabaseTooOld,
            "the database is too old",
        ),
        (
            ResidentChannelRefusalV1::CopyNotOurs,
            "the second place holds a copy",
        ),
        (
            ResidentChannelRefusalV1::UnknownHandedOutKeys(three),
            "3 handed-out provenance keys have no row",
        ),
        (
            ResidentChannelRefusalV1::KeysLost(three),
            "3 active provenance keys are lost",
        ),
        (
            ResidentChannelRefusalV1::KeyFileLostOrOld,
            "the provenance key file is lost or old",
        ),
    ];
    for (refusal, text) in refusals {
        let mut client = host.connect()?;
        client.start()?;
        client.send(&Request::Refused(refusal))?;
        client.closed();
        let status = host.status()?;
        assert!(
            status.contains(&format!("\nRefused start: {text}")),
            "{status}"
        );
        assert!(status.contains("\nTrouble: none"), "{status}");
        assert!(host
            .log
            .text()
            .contains(&format!("piglor-inference: {text}")));
        // The key file is closed, and nothing in it changed.
        let holder = ResidentKeyHolder::open(host.service().config(), file_key())?;
        assert_eq!(holder.facts().number, 1);
    }
    assert_eq!(host.log.text().lines().count(), refusals.len());

    let mut client = host.connect()?;
    client.started()?;
    client.state(None)?;
    // The last line of a state's upkeep is written after its answer.
    client.hello()?;
    let status = fs::read_to_string(host.run.path().join("keys.status.v1"))?;
    for line in [
        "Start with the Gateway: finished",
        "Refused start: none",
        "Trouble: none",
        "Key file number: 2",
        "Confirmed copy: none",
        "Deletions not yet final: 0",
        "Ready keys: 32",
        "Second place: not looked at yet",
    ] {
        assert!(
            status.lines().any(|found| found == line),
            "{line}: {status}"
        );
    }
    Ok(())
}

#[test]
fn a_held_lock_is_waited_for_and_never_reported_as_unreadable() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    let held = ResidentKeyHolder::open(host.service().config(), file_key())?;
    let mut client = host.connect()?;
    client.send(&Request::Start)?;
    thread::sleep(Duration::from_millis(250));
    drop(held);
    client.file()?;

    let host = Host::switched_on()?;
    let mut service = host.service();
    service.lock_limit = Duration::ZERO;
    host.serve_with(service)?;
    let held = ResidentKeyHolder::open(host.service().config(), file_key())?;
    let mut client = host.connect()?;
    client.send(&Request::Start)?;
    client.closed();
    host.require_status("Trouble: another process holds the resident key file")?;
    drop(held);
    Ok(())
}

#[test]
fn a_start_that_still_waits_ends_with_its_connection_or_another_question() -> TestResult {
    let host = Host::switched_on()?;
    let mut service = host.service();
    service.lock_limit = Duration::from_hours(1);
    host.serve_with(service)?;
    let held = ResidentKeyHolder::open(host.service().config(), file_key())?;
    let mut client = host.connect()?;
    client.send(&Request::Start)?;
    drop(client);
    host.require_status("Trouble: none")?;

    let mut client = host.connect()?;
    client.send(&Request::Start)?;
    client.send(&Request::Hello)?;
    client.closed();
    host.require_status("Trouble: a message came out of turn")?;
    drop(held);
    Ok(())
}

#[test]
fn a_malformed_frame_closes_the_connection() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    // A prefix that is cut short is only an end.
    let client = host.connect()?;
    (&client.0).write_all(&[0, 0])?;
    client.0.shutdown(Shutdown::Write)?;
    client.closed();
    host.require_status("Trouble: none")?;

    let mut unknown = Request::Hello.to_bytes()?;
    let last = unknown.len() - 1;
    unknown[last] ^= 1;
    for bytes in [
        vec![0, 0, 0, 0],
        vec![0xff, 0xff, 0xff, 0xff],
        vec![0, 0, 0, 9, 1],
        resident_channel_frame_v1(b"nothing like it")?,
        resident_channel_frame_v1(&unknown)?,
    ] {
        let client = host.connect()?;
        (&client.0).write_all(&bytes)?;
        client.0.shutdown(Shutdown::Write)?;
        client.closed();
        host.require_status("Trouble: a message was malformed or of an unknown version")?;
        // The service goes on, and a finished start forgets it.
        host.connect()?.started()?;
        host.require_status("Trouble: none")?;
    }
    Ok(())
}

#[test]
fn only_the_gateways_user_is_answered() -> TestResult {
    let host = Host::switched_on()?;
    let mut service = host.service();
    service.settings.gateway_uid = geteuid().as_raw() + 1;
    host.serve_with(service)?;
    let client = host.connect()?;
    client.closed();
    eventually("the peer wasn't named", || {
        let said = "a process of another user than the Gateway's connected";
        Ok(host.log.text().contains(said))
    })
}

#[test]
fn a_second_connection_waits_for_the_end_of_the_first() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    let mut first = host.connect()?;
    first.hello()?;
    let mut second = host.connect()?;
    second.send(&Request::Hello)?;
    second
        .0
        .set_read_timeout(Some(Duration::from_millis(1_200)))?;
    assert!(second.answer().is_err());
    first.hello()?;
    drop(first);
    second.0.set_read_timeout(Some(WAIT))?;
    let holder = ResidentHolderV1::Inference;
    assert_eq!(second.answer()?, Answer::Hello { holder });
    Ok(())
}

#[test]
fn a_copy_is_written_and_confirmed_after_the_start() -> TestResult {
    let host = Host::backed_up()?;
    host.serve()?;
    let mut client = host.connect()?;
    let (file, second_place) = client.start()?;
    assert_eq!((file.backup, second_place), (true, Some(EMPTY)));
    client.finish(&file)?;
    client.copy_is_confirmed()?;
    let state = client.state(None)?;
    assert_eq!((state.ready, state.second_place), (32, Some(EMPTY)));
    client.hello()?;
    let status = fs::read_to_string(host.run.path().join("keys.status.v1"))?;
    assert!(status.contains("\nConfirmed copy: number "), "{status}");
    drop(client);

    let (file, second_place) = host.connect()?.start()?;
    assert!(file.confirmed_number.is_some());
    assert_eq!(
        second_place,
        Some(ResidentChannelPlaceV1::Confirmed { writable: true })
    );
    Ok(())
}

/// The key file is closed at once, although the look is still out, and no
/// other job is sent there until it ends.
#[test]
fn a_hung_look_is_away_and_remembered_across_connections() -> TestResult {
    let host = Host::backed_up()?;
    let sent = host.serve_hanging(TICK)?;
    let mut client = host.connect()?;
    let (file, second_place) = client.start()?;
    assert_eq!(second_place, Some(ResidentChannelPlaceV1::Away));
    let hung = sent.recv_timeout(WAIT)?;
    client.finish(&file)?;
    client.state(None)?;
    client.hello()?;
    drop(client);
    eventually("the key file stayed open", || {
        Ok(ResidentKeyHolder::open(host.service().config(), file_key()).is_ok())
    })?;

    let mut client = host.connect()?;
    let (file, second_place) = client.start()?;
    assert_eq!(second_place, Some(ResidentChannelPlaceV1::Away));
    assert!(sent.try_recv().is_err());

    // Once it has ended, the next ones go out again.
    hung();
    client.finish(&file)?;
    sent.recv_timeout(WAIT)?();
    sent.recv_timeout(WAIT)?();
    client.copy_is_confirmed()
}

#[test]
fn a_look_that_hangs_holds_no_key_file_once_the_gateway_is_gone() -> TestResult {
    let host = Host::backed_up()?;
    let sent = host.serve_hanging(Duration::from_hours(1))?;
    let mut client = host.connect()?;
    client.send(&Request::Start)?;
    let hung = sent.recv_timeout(WAIT)?;
    drop(client);
    eventually("the key file stayed open", || {
        Ok(ResidentKeyHolder::open(host.service().config(), file_key()).is_ok())
    })?;
    // Its answer has nobody left to go to.
    hung();
    host.require_status("Trouble: none")
}

#[test]
fn a_look_that_comes_late_still_leads_to_a_copy() -> TestResult {
    let host = Host::backed_up()?;
    let sent = host.serve_hanging(TICK)?;
    let mut client = host.connect()?;
    let (file, _) = client.start()?;
    let late = sent.recv_timeout(WAIT)?;
    client.finish(&file)?;
    client.hello()?;
    assert!(sent.try_recv().is_err());
    late();
    sent.recv_timeout(WAIT)?();
    client.copy_is_confirmed()
}

/// Hands the connection its next event, which it takes on this thread.
fn step(connection: &mut ConnectionV1<'_>, received: &Receiver<EventV1>) -> TestResult {
    connection
        .step(received)
        .map_err(|end| end.to_string().into())
}

/// A look taken for the start that waits for it, and one that comes after its
/// start and leads to a copy. Nothing here runs beside the test.
#[test]
fn a_look_is_taken_on_time_or_for_a_copy() -> TestResult {
    let host = Host::backed_up()?;
    let (jobs, sent) = channel::<PlaceJobV1>();
    let mut service = host.service();
    service.jobs.run = Box::new(move |job| drop(jobs.send(job)));

    // The look has answered before the connection turns to it.
    {
        let (ours, theirs) = UnixStream::pair()?;
        ours.set_read_timeout(Some(WAIT))?;
        let mut client = Client(ours);
        let (events, received) = sync_channel(1);
        let mut connection = ConnectionV1::new(&mut service, &theirs, events.clone());
        events.send(EventV1::Heard(Ok(Request::Start)))?;
        step(&mut connection, &received)?;
        sent.try_recv()?();
        step(&mut connection, &received)?;
        assert_eq!(client.file()?.1, Some(EMPTY));
    }

    // The start is answered without the look, and finished before it comes.
    service.jobs.start_limit = TICK;
    let (ours, theirs) = UnixStream::pair()?;
    ours.set_read_timeout(Some(WAIT))?;
    let mut client = Client(ours);
    let (events, received) = sync_channel(1);
    let mut connection = ConnectionV1::new(&mut service, &theirs, events.clone());
    events.send(EventV1::Heard(Ok(Request::Start)))?;
    step(&mut connection, &received)?;
    step(&mut connection, &received)?;
    let (file, second_place) = client.file()?;
    assert_eq!(second_place, Some(ResidentChannelPlaceV1::Away));
    let late = sent.try_recv()?;
    events.send(EventV1::Heard(Ok(Request::Begin(plan(&file)))))?;
    step(&mut connection, &received)?;
    assert_eq!(client.answer()?, Answer::Begun { left: Vec::new() });
    events.send(EventV1::Heard(Ok(Request::Finish)))?;
    step(&mut connection, &received)?;
    assert!(matches!(client.answer()?, Answer::Finished { .. }));

    // The late look starts the copy, which the next state says is confirmed.
    late();
    step(&mut connection, &received)?;
    sent.try_recv()?();
    step(&mut connection, &received)?;
    events.send(EventV1::Heard(Ok(sync(None))))?;
    step(&mut connection, &received)?;
    let Answer::State(state) = client.answer()? else {
        return Err("no state".into());
    };
    assert!(state.receipt.is_some());
    Ok(())
}

/// What a copy changed is in the status without a question from the Gateway.
#[test]
fn the_status_is_written_again_after_a_copy() -> TestResult {
    let host = Host::backed_up()?;
    let sent = host.serve_hanging(TICK)?;
    let mut client = host.connect()?;
    let (file, _) = client.start()?;
    let look = sent.recv_timeout(WAIT)?;
    client.finish(&file)?;
    // Answered once the status of the finished start is written.
    client.hello()?;
    look();
    sent.recv_timeout(WAIT)?();
    let status = host.run.path().join("keys.status.v1");
    eventually("the status kept the old copy", || {
        let text = fs::read_to_string(&status);
        Ok(text.is_ok_and(|text| text.contains("\nConfirmed copy: number ")))
    })
}

#[test]
fn a_key_file_that_a_failed_write_closed_ends_the_connection() -> TestResult {
    const CLOSED: &str = "Trouble: a failed write left the resident key file closed";
    let host = Host::switched_on()?;
    host.serve()?;
    let mut client = host.connect()?;
    client.started()?;
    for _ in 0..15 {
        client.reserve(false)?;
    }
    host.break_key_file()?;
    // This one makes the keys low, and the new ones can't be written.
    client.reserve(false)?;
    client.closed();
    host.require_status(CLOSED)?;

    let host = Host::switched_on()?;
    host.serve()?;
    let mut client = host.connect()?;
    client.started()?;
    client.state(None)?;
    host.break_key_file()?;
    client.send(&Request::Destroy {
        deletion: retention(vec![[9; 16]]),
        time: TIME,
    })?;
    client.closed();
    host.require_status(CLOSED)?;

    let host = Host::switched_on()?;
    host.serve()?;
    let mut client = host.connect()?;
    let (file, _) = client.start()?;
    host.break_key_file()?;
    client.send(&Request::Begin(plan(&file)))?;
    client.closed();
    host.require_status(CLOSED)
}

#[test]
fn a_socket_that_fails_ends_the_service() -> TestResult {
    let host = Host::new()?;
    let listener = bind(&host.socket())?;
    listener.set_nonblocking(true)?;
    let error = host.service().serve(&listener);
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    let path = host.run.path().join("keys.status.v1");
    let status = fs::read_to_string(&path)?;
    assert!(status.starts_with("PiglorOS.ProvenanceKeysStatus.v1\n"));
    assert!(status.contains("\nStart with the Gateway: not finished"));
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o7777, 0o600);
    Ok(())
}

#[test]
fn an_answer_to_a_peer_that_is_gone_fails() -> TestResult {
    let (ours, theirs) = UnixStream::pair()?;
    drop(theirs);
    assert_eq!(
        write_answer(&ours, &Answer::Done),
        Err(ConnectionEndV1::NotAnswered)
    );
    Ok(())
}

/// A started holder with an empty key file.
fn empty_holder(host: &Host) -> TestResult<ResidentKeyHolder> {
    let mut holder = ResidentKeyHolder::open(host.service().config(), file_key())?;
    let facts = holder.facts();
    let plan = ResidentFilePlanV1 {
        file_id: facts.file_id,
        number: facts.number,
        actions: ResidentFileActionsV1::default(),
    };
    holder.begin_file_start(&plan, TIME)?;
    assert_eq!(holder.finish_start()?.record, None);
    Ok(holder)
}

#[test]
fn a_deletion_that_does_not_fit_is_answered() -> TestResult {
    let host = Host::switched_on()?;
    let mut holder = empty_holder(&host)?;
    // So many ids that an entry naming them passes the bound of the log.
    let ids = (1..=3_600_000_u128).map(u128::to_be_bytes).collect();
    let destroy = Request::Destroy {
        deletion: retention(ids),
        time: TIME,
    };
    assert_eq!(
        use_keys(&mut holder, destroy, false),
        Ok(Answer::DoesNotFit)
    );
    Ok(())
}

#[test]
fn no_key_is_left_once_every_one_is_reserved() -> TestResult {
    let host = Host::switched_on()?;
    let mut holder = empty_holder(&host)?;
    let none = Ok(Answer::Reserved { key_id: None });
    assert_eq!(use_keys(&mut holder, RESERVE, false), none);
    Ok(())
}

#[test]
fn the_state_says_that_new_keys_did_not_fit() -> TestResult {
    let host = Host::switched_on()?;
    let holder = empty_holder(&host)?;
    assert!(wire::state(&holder, None, true).full);
    assert!(!wire::state(&holder, None, false).full);
    Ok(())
}

/// The state and the status keep saying that a copy isn't ours while the disk
/// that holds it is away.
#[test]
fn a_foreign_copy_stays_held_while_its_place_is_away() -> TestResult {
    const COPY: &str = "provenance-keys.v1.copy";
    let other = Host::backed_up()?;
    other.serve()?;
    let mut client = other.connect()?;
    client.started()?;
    client.copy_is_confirmed()?;
    drop(client);

    let host = Host::backed_up()?;
    fs::copy(other.place.path().join(COPY), host.place.path().join(COPY))?;
    let mut holder = empty_holder(&host)?;
    let look = |holder: &mut ResidentKeyHolder| -> TestResult {
        let found = holder.begin_look(TIME)?.run();
        holder.take_look(&found)?;
        Ok(())
    };
    look(&mut holder)?;
    let not_ours = Some(ResidentChannelPlaceV1::NotOurs);
    assert_eq!(wire::state(&holder, None, false).second_place, not_ours);

    for entry in fs::read_dir(host.place.path())? {
        fs::remove_file(entry?.path())?;
    }
    look(&mut holder)?;
    assert_eq!(wire::state(&holder, None, false).second_place, not_ours);
    let text = status_text(StandingV1::default(), Some(&holder.status()));
    assert!(text.lines().any(|line| line == NOT_OURS_HOLD), "{text}");
    Ok(())
}

#[test]
fn each_answer_of_the_second_place_has_its_form_and_its_words() {
    let status = |answer| {
        let host = Host::switched_on()?;
        let mut status = empty_holder(&host)?.status();
        status.last_answer = Some(answer);
        Ok::<_, Box<dyn Error>>(status_text(StandingV1::default(), Some(&status)))
    };
    for writable in [false, true] {
        for (answer, form, words) in [
            (
                ResidentPlaceAnswerV1::Away,
                ResidentChannelPlaceV1::Away,
                "it can't be used",
            ),
            (
                ResidentPlaceAnswerV1::NotOurs,
                ResidentChannelPlaceV1::NotOurs,
                "it holds a copy that this host may not replace",
            ),
            (
                ResidentPlaceAnswerV1::Empty { writable },
                ResidentChannelPlaceV1::Empty { writable },
                "it held no copy at the last look",
            ),
            (
                ResidentPlaceAnswerV1::Confirmed { writable },
                ResidentChannelPlaceV1::Confirmed { writable },
                "it held the last confirmed copy at the last look",
            ),
            (
                ResidentPlaceAnswerV1::Replaceable { writable },
                ResidentChannelPlaceV1::Replaceable { writable },
                "it held another copy, which may be replaced, at the last look",
            ),
        ] {
            assert_eq!(wire::place(answer), form);
            let text = status(answer);
            let line = format!("\nSecond place: {words}");
            assert!(text.is_ok_and(|text| text.ends_with(&line)), "{words}");
        }
    }
}

#[test]
fn the_socket_is_for_the_group_and_the_status_for_the_service() -> TestResult {
    let host = Host::switched_on()?;
    host.serve()?;
    host.status()?;
    let mode = |path: &Path| fs::metadata(path).map(|found| found.permissions().mode() & 0o7777);
    assert_eq!(mode(&host.socket())?, 0o660);
    assert_eq!(mode(&host.run.path().join("keys.status.v1"))?, 0o600);
    Ok(())
}
