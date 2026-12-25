#![cfg(target_os = "linux")]
//! Public-interface tests for the writer lock of the publication store: a second writer is
//! refused, every writing operation holds the lock from its first store call to its last, and
//! readers take none.

pub mod support;

use pos_conformance::conformance_publication::{
    ConformanceHistoryAnchorV1, ConformancePublicationErrorV1 as Error,
    ConformancePublicationStorePortV1, ConformancePublisherV1, CreateOutcomeV1,
    FilesystemPublicationStoreV1, GovernancePublicationV1, PublishedObjectKindV1,
    PublishedObjectV1, RemovalRequestV1, StoreEntryV1,
};
use pos_conformance::{
    ConformanceArtifactKindV1 as ArtifactKind, ConformanceHistoryRecordKindV1 as Kind,
    ConformanceHistoryV1, ConformanceRetentionV1,
};
use std::cell::Cell;
use std::fs::{self, File, TryLockError};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use support::publication_fixture::{
    chs1, init_store, tree_snapshot, with_signer, Inputs, Sandbox, HISTORY_SEED,
};
use support::TestResult;

type Lock = <FilesystemPublicationStoreV1 as ConformancePublicationStorePortV1>::WriterLock;

fn open(sandbox: &Sandbox) -> TestResult<FilesystemPublicationStoreV1> {
    Ok(FilesystemPublicationStoreV1::open_v1(
        &sandbox.path("store"),
    )?)
}

/// Whether another file description holds the lock on `marker`. A probe that takes the lock
/// unlocks it, so that no forked process can keep it.
fn is_held(marker: &Path) -> bool {
    File::open(marker).is_ok_and(|file| {
        let held = matches!(file.try_lock(), Err(TryLockError::WouldBlock));
        drop(file.unlock());
        held
    })
}

/// Publish `history` with `records` on top of `anchor`.
fn govern<S: ConformancePublicationStorePortV1>(
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    anchor: ConformanceHistoryAnchorV1,
    history: &[&[u8]],
    records: &[&[u8]],
) -> TestResult<Result<ConformanceHistoryAnchorV1, Error>> {
    let outcome = inputs.with_bundle(|trust| {
        let input = GovernancePublicationV1 {
            segments: &[],
            history,
            records,
            trust: *trust,
            valid_through: &inputs.valid_through,
        };
        with_signer(HISTORY_SEED, |signer| {
            publisher.publish_governance_v1(&input, anchor, signer)
        })
    })?;
    Ok(outcome.map(|history| history.checkpoint))
}

fn renew<S: ConformancePublicationStorePortV1>(
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    anchor: ConformanceHistoryAnchorV1,
) -> TestResult<Result<ConformanceHistoryAnchorV1, Error>> {
    inputs.with_bundle(|trust| {
        with_signer(HISTORY_SEED, |signer| {
            publisher.renew_history_checkpoint_v1(anchor, trust, &inputs.valid_through, signer)
        })
    })
}

fn remove<S: ConformancePublicationStorePortV1>(
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    anchor: ConformanceHistoryAnchorV1,
    retention_record_digest: [u8; 32],
) -> TestResult<Result<ConformanceHistoryAnchorV1, Error>> {
    let removed = inputs.with_bundle(|trust| {
        let request = RemovalRequestV1 {
            retention_record_digest,
            profile_digest: inputs.report.profile_digest,
            today: "2027-01-01",
            current_stable_major: 2,
            trust: *trust,
            anchor,
            valid_through: &inputs.valid_through,
        };
        with_signer(HISTORY_SEED, |signer| {
            publisher.remove_retired_v1(&request, signer)
        })
    })?;
    Ok(removed.map(|(_, anchor)| anchor))
}

/// The refusal of each publisher operation on a checkpoint the store does not hold, which a
/// writer meets only after it has the lock.
fn refusals(
    publisher: &mut ConformancePublisherV1<FilesystemPublicationStoreV1>,
    inputs: &Inputs,
) -> TestResult<[Option<Error>; 4]> {
    let anchor = ConformanceHistoryAnchorV1 {
        sequence: 99,
        checkpoint_digest: [0; 32],
    };
    Ok([
        inputs.publish(publisher, anchor).err(),
        govern(publisher, inputs, anchor, &[], &[])?.err(),
        renew(publisher, inputs, anchor)?.err(),
        remove(publisher, inputs, anchor, [0; 32])?.err(),
    ])
}

fn orphan() -> (StoreEntryV1, &'static [u8]) {
    let bytes: &[u8] = b"fixture bundle";
    let object = PublishedObjectV1 {
        kind: PublishedObjectKindV1::FixtureBundle,
        name: *blake3::hash(bytes).as_bytes(),
    };
    (StoreEntryV1::Object(object), bytes)
}

#[test]
fn a_second_writer_is_refused_while_the_lock_is_held_and_readers_are_not() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut publisher = sandbox.publisher()?;
    let inputs = Inputs::new()?;
    let anchor = inputs
        .publish(&mut publisher, sandbox.anchor()?)?
        .checkpoint;
    let report = inputs.report.report_digest;

    let mut holder = open(&sandbox)?;
    let held: Lock = holder.lock_writer()?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    assert_eq!(
        refusals(&mut publisher, &inputs)?,
        [(); 4].map(|()| Some(Error::StoreWriterBusy))
    );
    let (entry, bytes) = orphan();
    let mut other = open(&sandbox)?;
    assert_eq!(
        other.create(&entry, bytes).err(),
        Some(Error::StoreWriterBusy)
    );
    assert_eq!(
        other.remove(&StoreEntryV1::ReportIndex(report)).err(),
        Some(Error::StoreWriterBusy)
    );
    assert_eq!(
        holder.clone().lock_writer().err(),
        Some(Error::StoreWriterBusy)
    );
    assert!(init_store(&sandbox.path("store"), &inputs).is_err());
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);

    let reader = ConformancePublisherV1::new(open(&sandbox)?);
    assert!(reader
        .verify_published_report_v1(&report, inputs.pins, anchor)
        .is_ok());
    assert!(reader
        .checkpointed_history_v1(inputs.report.profile_digest, inputs.pins, anchor)
        .is_ok());

    // The holding handle writes under its own lock, and may take it again.
    let again = holder.lock_writer()?;
    assert_eq!(holder.create(&entry, bytes), Ok(CreateOutcomeV1::Created));
    drop(again);
    assert!(is_held(&sandbox.path("store/STORE")));

    drop(held);
    assert!(!is_held(&sandbox.path("store/STORE")));
    assert_eq!(
        refusals(&mut publisher, &inputs)?,
        [(); 4].map(|()| Some(Error::HistoryRolledBack))
    );
    assert_eq!(other.remove(&entry), Ok(()));
    Ok(())
}

/// A store that counts its calls and those made while the writer lock is free.
struct Watching {
    inner: FilesystemPublicationStoreV1,
    marker: PathBuf,
    calls: Rc<Cell<usize>>,
    unheld: Rc<Cell<usize>>,
}

impl Watching {
    fn watch(&self) {
        self.calls.set(self.calls.get() + 1);
        if !is_held(&self.marker) {
            self.unheld.set(self.unheld.get() + 1);
        }
    }
}

impl ConformancePublicationStorePortV1 for Watching {
    type WriterLock = Lock;

    fn lock_writer(&mut self) -> Result<Self::WriterLock, Error> {
        self.inner.lock_writer()
    }

    fn read(&self, entry: &StoreEntryV1, max_bytes: usize) -> Result<Option<Vec<u8>>, Error> {
        self.watch();
        self.inner.read(entry, max_bytes)
    }

    fn create(&mut self, entry: &StoreEntryV1, bytes: &[u8]) -> Result<CreateOutcomeV1, Error> {
        self.watch();
        self.inner.create(entry, bytes)
    }

    fn remove(&mut self, entry: &StoreEntryV1) -> Result<(), Error> {
        self.watch();
        self.inner.remove(entry)
    }

    fn checkpoint_sequences(&self) -> Result<Vec<u64>, Error> {
        self.watch();
        self.inner.checkpoint_sequences()
    }
}

#[test]
fn every_writing_operation_holds_the_lock_for_all_of_its_store_calls() -> TestResult {
    let sandbox = Sandbox::new()?;
    let marker = sandbox.path("store/STORE");
    let calls = Rc::new(Cell::new(0));
    let unheld = Rc::new(Cell::new(0));
    let mut publisher = ConformancePublisherV1::new(Watching {
        inner: sandbox.store()?,
        marker: marker.clone(),
        calls: Rc::clone(&calls),
        unheld: Rc::clone(&unheld),
    });
    let inputs = Inputs::new()?;
    let checked = |operation: &str| {
        assert!(calls.replace(0) > 0, "{operation}");
        assert_eq!(unheld.get(), 0, "{operation}");
        assert!(!is_held(&marker), "{operation}");
    };

    let anchor = inputs
        .publish(&mut publisher, sandbox.anchor()?)?
        .checkpoint;
    checked("publish report");

    let record = ConformanceRetentionV1::new(
        inputs.report.report_digest,
        ArtifactKind::Report,
        "2025-01-01",
        0,
    )?;
    let history = ConformanceHistoryV1::new(inputs.report.profile_digest)
        .append(Kind::Retention, record.record_digest);
    let history = chs1(&history)?;
    let bytes = record.to_canonical_cbor()?;
    let anchor = govern(&mut publisher, &inputs, anchor, &[&history], &[&bytes])??;
    checked("publish governance");

    let anchor = renew(&mut publisher, &inputs, anchor)??;
    checked("renew");

    remove(&mut publisher, &inputs, anchor, record.record_digest)??;
    checked("remove");
    Ok(())
}

#[test]
fn the_lock_is_taken_only_on_the_regular_marker_file_of_a_store() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut store = sandbox.store()?;
    let marker = sandbox.path("store/STORE");
    let moved = sandbox.path("moved");
    fs::rename(&marker, &moved)?;
    let (entry, bytes) = orphan();
    assert_eq!(store.lock_writer().err(), Some(Error::NotAStore));
    assert_eq!(store.create(&entry, bytes).err(), Some(Error::NotAStore));
    symlink(&moved, &marker)?;
    assert_eq!(store.lock_writer().err(), Some(Error::StoreRead));
    fs::remove_file(&marker)?;
    fs::create_dir(&marker)?;
    assert_eq!(store.lock_writer().err(), Some(Error::UnsafeEntry));
    fs::remove_dir(&marker)?;
    fs::rename(&moved, &marker)?;
    assert!(store.lock_writer().is_ok());
    Ok(())
}
