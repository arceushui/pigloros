#![cfg(any(test, feature = "test-support"))]
//! Key destruction in the owner process: the destruction inventory pass, the
//! per-artifact receipts, the SNL1 row replacement and the finalization.
//!
//! [`resume_destructions`] runs under the held owner lifetime lock, after
//! orphan recovery, as the last startup step of
//! [`crate::root::OwnerRootV1::compose`]. It resumes every
//! `SubjectDataEncryption` identity that the key registry holds as
//! `DestructionPending`, one identity at a time. A failure of one identity
//! leaves it pending and is reported, and the pass goes on with the next
//! identity; only a quarantined store context ends the pass, so the
//! identities after it are not attempted. [`destroy_identity`] runs the
//! same steps for one request whose exclusive owner lock the caller holds.
//!
//! For each identity the steps run in this order, each store write in its own
//! guarded transaction:
//!
//! 1. the receipts already recorded for the request are read;
//! 2. the artifact directory is inventoried. Only entries that name the
//!    identity can fail it: an entry under a reserved name of the identity that
//!    is not a regular file or parses as neither codec, a file under the
//!    identity's reserved name of the other kind, and a file of the identity
//!    that is not private, refuse with
//!    [`DestructionFailureV1::ArtifactInventoryUnrecognized`]. Entries of other
//!    identities, and unreserved entries that name no key, are ignored. A
//!    directory that cannot be listed within its bounds is
//!    [`DestructionFailureV1::DestructionRetryLater`];
//! 3. for the wrap and the binding, each present file of the kind, under a
//!    reserved name or under any other name, is opened and locked, its file
//!    identity observed, and a `Started` receipt committed before the unlink.
//!    After the durable deletion succeeds each receipt is confirmed. A kind
//!    with no file records the absent-at-start marker instead;
//! 4. the SNL1 row gets the same `Started` then `Confirmed` pair around one
//!    checked ledger replacement without the row. A `Started` receipt whose
//!    row is already gone gets the same checked replacement again;
//! 5. the directory and the ledger are checked once more: a file or a row of
//!    the identity that is still there, or that appeared after its receipt was
//!    confirmed, keeps the identity pending;
//! 6. the store finalizes the registry tombstone once every receipt is
//!    confirmed.
//!
//! Every step resumes from the recorded state. A receipt whose file is gone
//! is confirmed; a file that is present under another identity than the one
//! recorded refuses with [`DestructionFailureV1::ArtifactIdentityMismatch`]
//! and deletes nothing. A write that never began because the store was busy is
//! retried on the backoff schedule of the consent journal; once the schedule
//! is exhausted, or when any file, ledger or store step fails, the identity
//! stays pending with [`DestructionFailureV1::DestructionRetryLater`]. A
//! quarantined store context is reported as
//! [`DestructionFailureV1::ContextQuarantined`].
//!
//! The absence evidence of a deleted file is the fixed text `ENOENT`. The
//! evidence of a kind that was absent at the start is a digest fixed by the
//! identity and the kind, the same on a first run and on a resume. The
//! evidence of a replaced SNL1 row is the SHA-256 of the ledger bytes that
//! lack the row.

use std::time::Duration;

use pos_core::error::CoreError;
use pos_core::{KeyDestructionRequestV1, KeyIdentityV1};
use pos_crypto::subject_field_read::SubjectFieldOwnerReadErrorV1;
use pos_crypto::subject_nonce_ledger::{
    absent_at_start_evidence, sha256_evidence, AbsentArtifactKindV1, SubjectNonceLedgerRowV1,
    SubjectNonceLedgerV1, SubjectStoreFileIdV1,
};
use pos_owner_bridge::encryptor_lock::linux::{
    SubjectEncryptorLock, SubjectKeyArtifactBeginError, SubjectKeyArtifactKind,
    SubjectKeyArtifactName, SubjectKeyArtifactObservation, SubjectOwnerExclusiveGuard,
};
use pos_store::owner_store_binding::{
    OwnerStoreBindingErrorV1, ProtectedStoreFileBindingV1, QualifiedSqliteStoreV1,
};
use pos_store::sqlite::owner_store_adapters::{
    begin_subject_destructions, complete_key_destruction, confirm_key_deletion,
    key_deletion_receipts, pending_key_destructions, record_key_deletion_started,
    DESTROY_AUTHORIZATION_CONFLICT,
};
use pos_store::sqlite::subject_key_deletion::{
    SubjectKeyDeletionArtifactV1, SubjectKeyDeletionRowV1, SubjectKeyDeletionStateV1,
    ABSENT_AT_START_IDENTITY,
};

use crate::enrollment::{read_ledger, write_ledger};
use crate::inventory::Inventory;

/// The sleeps before attempts 2 to 8 of a write that never began.
const BACKOFF_MILLIS: [u64; 7] = [10, 20, 40, 80, 160, 320, 640];

/// The absence evidence of a file whose deletion was confirmed.
const FILE_ABSENCE_EVIDENCE: &[u8] = b"ENOENT";

/// A file of the identity that the inventory matched: its kind, its raw
/// directory entry name and the file the pass read.
type Matched = (SubjectKeyArtifactKind, Vec<u8>, [u64; 2]);

/// Whether every observed file of `kind` that the inventory matched is the
/// file the inventory read.
fn unchanged(
    matched: &[Matched],
    kind: SubjectKeyArtifactKind,
    observed: &[SubjectKeyArtifactObservation],
) -> bool {
    observed.iter().all(|observation| {
        matched
            .iter()
            .filter(|(found, name, _)| *found == kind && *name == observation.name)
            .all(|(_, _, file_id)| *file_id == observation.file_id)
    })
}

/// Why one identity stays `DestructionPending`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DestructionFailureV1 {
    /// A file is present under another identity than the one recorded for it,
    /// or an absent-at-start artifact appeared. Nothing was deleted; an
    /// operator must act.
    #[error("artifact identity mismatch")]
    ArtifactIdentityMismatch,
    /// The inventory found an entry of the identity that is not a regular
    /// file, a reserved name that parses as neither codec, or a file of the
    /// identity that is not private, or the identity can name no key file, as
    /// the nil subject cannot. Only an operator clears it.
    #[error("artifact inventory unrecognized")]
    ArtifactInventoryUnrecognized,
    /// The store stayed busy for the whole backoff schedule, or a store,
    /// file or ledger step failed. A later start resumes the identity.
    #[error("destruction pending, retry later")]
    DestructionRetryLater,
    /// The store context is quarantined, so no later store step can run in
    /// this process.
    #[error("owner store context quarantined")]
    ContextQuarantined,
    /// A destruction of the owner's key is already pending under another
    /// authorization; the pass marked and destroyed nothing.
    #[error("destruction pending under another authorization")]
    AuthorizationConflict,
}

/// What one pass over the pending destructions did.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DestructionReportV1 {
    /// The identities whose tombstone this pass committed.
    pub destroyed: Vec<KeyIdentityV1>,
    /// The identities left pending, with why.
    pub failed: Vec<(KeyIdentityV1, DestructionFailureV1)>,
}

type Outcome<T = ()> = Result<T, DestructionFailureV1>;

const RETRY_LATER: DestructionFailureV1 = DestructionFailureV1::DestructionRetryLater;
const MISMATCH: DestructionFailureV1 = DestructionFailureV1::ArtifactIdentityMismatch;
const UNRECOGNIZED: DestructionFailureV1 = DestructionFailureV1::ArtifactInventoryUnrecognized;

/// Resume every pending `SubjectDataEncryption` destruction of the bound
/// `store` under the held `lock`.
///
/// # Errors
/// Returns `DestructionRetryLater` when the pending requests cannot be read
/// within the backoff schedule, and `ContextQuarantined` when the store
/// context is quarantined. A failure of one identity is not an error: it is
/// listed in the report and the identity stays pending. A quarantine met
/// during the pass is listed too and ends the pass.
pub fn resume_destructions(
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
) -> Outcome<DestructionReportV1> {
    resume_with(lock, store, &mut std::thread::sleep)
}

/// Run destruction steps 3 to 6 for `request`, whose subject owner's exclusive
/// lock the caller holds as `owner`.
///
/// # Errors
/// Returns why the identity stays `DestructionPending`.
pub fn destroy_identity(
    lock: &SubjectEncryptorLock,
    owner: &SubjectOwnerExclusiveGuard<'_>,
    store: &mut QualifiedSqliteStoreV1,
    request: KeyDestructionRequestV1,
) -> Outcome {
    names_of(&request)
        .and_then(|names| destroy_with(lock, owner, store, request, names, &mut std::thread::sleep))
}

/// Destroy every live `SubjectDataEncryption` key of `owner_id` in the bound
/// `store` under the held `lock`.
///
/// The owner's exclusive lock is taken first. Every live epoch then becomes
/// `DestructionPending` in one store transaction, and the destruction steps
/// run for each epoch in ascending order. A failure of one epoch leaves it
/// pending and is reported, and the pass goes on with the next epoch; a
/// quarantined store context ends the pass.
///
/// # Errors
/// Returns `DestructionRetryLater` when the owner's lock is held elsewhere,
/// when the marking fails, and when the store stays busy for the whole
/// backoff schedule, `AuthorizationConflict` when a destruction of the owner's
/// key is already pending under another authorization (nothing is marked), and
/// `ContextQuarantined` when the store context is quarantined. A failure of
/// one epoch is not an error: it is listed in the report and the epoch stays
/// pending.
pub fn destroy_owner(
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
    owner_id: &str,
) -> Outcome<DestructionReportV1> {
    destroy_owner_with(lock, store, owner_id, &mut std::thread::sleep)
}

fn destroy_owner_with(
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
    owner_id: &str,
    sleep: &mut dyn FnMut(Duration),
) -> Outcome<DestructionReportV1> {
    lock.try_lock_subject_owner_exclusive(owner_id)
        .or(Err(RETRY_LATER))
        .and_then(|owner| {
            mark_pending(&mut *store, &mut *sleep, owner_id)
                .map(|requests| destroy_each(lock, &owner, store, requests, sleep))
        })
}

fn mark_pending(
    store: &mut QualifiedSqliteStoreV1,
    sleep: &mut dyn FnMut(Duration),
    owner_id: &str,
) -> Outcome<Vec<KeyDestructionRequestV1>> {
    Stores { store, sleep }.run(|binding| begin_subject_destructions(binding, owner_id))
}

fn destroy_each(
    lock: &SubjectEncryptorLock,
    owner: &SubjectOwnerExclusiveGuard<'_>,
    store: &mut QualifiedSqliteStoreV1,
    requests: Vec<KeyDestructionRequestV1>,
    sleep: &mut dyn FnMut(Duration),
) -> DestructionReportV1 {
    report_of(requests.into_iter().map(|request| {
        (
            request.identity,
            names_of(&request).and_then(|names| {
                destroy_with(lock, owner, &mut *store, request, names, &mut *sleep)
            }),
        )
    }))
}

/// Collect the outcomes in order, stopping after the first quarantined
/// context so that no later epoch is attempted.
fn report_of(outcomes: impl IntoIterator<Item = (KeyIdentityV1, Outcome)>) -> DestructionReportV1 {
    let mut report = DestructionReportV1::default();
    for (identity, outcome) in outcomes {
        match outcome {
            Ok(()) => report.destroyed.push(identity),
            Err(failure) => {
                report.failed.push((identity, failure));
                if failure == DestructionFailureV1::ContextQuarantined {
                    break;
                }
            }
        }
    }
    report
}

fn resume_with(
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
    sleep: &mut dyn FnMut(Duration),
) -> Outcome<DestructionReportV1> {
    let mut stores = Stores { store, sleep };
    stores.run(pending_key_destructions).map(|pending| {
        resume_each(pending, |request| {
            resume_one(lock, &mut *stores.store, request, &mut *stores.sleep)
        })
    })
}

/// Attempt each request in order. A quarantined context ends the pass, so no
/// later request is attempted.
fn resume_each(
    requests: Vec<KeyDestructionRequestV1>,
    mut attempt: impl FnMut(KeyDestructionRequestV1) -> Outcome,
) -> DestructionReportV1 {
    report_of(
        requests
            .into_iter()
            .map(|request| (request.identity, attempt(request))),
    )
}

fn resume_one(
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
    request: KeyDestructionRequestV1,
    sleep: &mut dyn FnMut(Duration),
) -> Outcome {
    names_of(&request).and_then(|names| {
        lock.try_lock_subject_owner_exclusive(request.identity.owner_id.as_str())
            .or(Err(RETRY_LATER))
            .and_then(|owner| destroy_with(lock, &owner, store, request, names, sleep))
    })
}

/// The reserved names of the wrap and the binding of the identity.
///
/// An identity that no key file can be named for, such as one of the nil
/// subject, can never be destroyed by the owner.
fn names_of(request: &KeyDestructionRequestV1) -> Outcome<[SubjectKeyArtifactName; 2]> {
    let (owner, epoch) = (request.identity.owner_id.as_str(), request.identity.epoch);
    SubjectKeyArtifactName::new(SubjectKeyArtifactKind::Wrap, owner, epoch)
        .zip(SubjectKeyArtifactName::new(
            SubjectKeyArtifactKind::Binding,
            owner,
            epoch,
        ))
        .map(Into::into)
        .ok_or(UNRECOGNIZED)
}

fn destroy_with(
    lock: &SubjectEncryptorLock,
    owner: &SubjectOwnerExclusiveGuard<'_>,
    store: &mut QualifiedSqliteStoreV1,
    request: KeyDestructionRequestV1,
    names: [SubjectKeyArtifactName; 2],
    sleep: &mut dyn FnMut(Duration),
) -> Outcome {
    Destruction {
        lock,
        owner,
        stores: Stores { store, sleep },
        request,
        names,
    }
    .run()
}

/// The qualified store with the sleeper of its backoff schedule.
struct Stores<'a> {
    store: &'a mut QualifiedSqliteStoreV1,
    sleep: &'a mut dyn FnMut(Duration),
}

/// Why one attempt of a store write did not finish.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// The write never began; the schedule retries it.
    Busy,
    /// The write ended in this failure.
    Fail(DestructionFailureV1),
}

impl Stores<'_> {
    /// Run `operation` in one guarded transaction, repeating an attempt that
    /// never began on the backoff schedule.
    fn run<T>(
        &mut self,
        mut operation: impl FnMut(&mut ProtectedStoreFileBindingV1<'_>) -> Result<T, CoreError>,
    ) -> Outcome<T> {
        let mut result = self.attempt(&mut operation);
        for millis in BACKOFF_MILLIS {
            if !matches!(result, Err(Step::Busy)) {
                break;
            }
            (self.sleep)(Duration::from_millis(millis));
            result = self.attempt(&mut operation);
        }
        result.map_err(|step| match step {
            Step::Busy => RETRY_LATER,
            Step::Fail(failure) => failure,
        })
    }

    fn attempt<T>(
        &mut self,
        operation: &mut impl FnMut(&mut ProtectedStoreFileBindingV1<'_>) -> Result<T, CoreError>,
    ) -> Result<T, Step> {
        self.store
            .guarded(operation)
            .map_err(refusal)
            .and_then(|ran| ran.map_err(|error| Step::Fail(failure_of(&error))))
    }
}

/// The failure of an operation that began and ended in `error`.
fn failure_of(error: &CoreError) -> DestructionFailureV1 {
    match error {
        CoreError::Storage(message) if message == DESTROY_AUTHORIZATION_CONFLICT => {
            DestructionFailureV1::AuthorizationConflict
        }
        _ => RETRY_LATER,
    }
}

/// A refused store operation: only a quarantined context ends the attempt; a
/// busy store or an operation already active never began the write, so the
/// schedule retries it.
const fn refusal(error: OwnerStoreBindingErrorV1) -> Step {
    match error {
        OwnerStoreBindingErrorV1::Quarantined
        | OwnerStoreBindingErrorV1::Admission(SubjectFieldOwnerReadErrorV1::ContextQuarantined) => {
            Step::Fail(DestructionFailureV1::ContextQuarantined)
        }
        _ => Step::Busy,
    }
}

/// One identity's destruction, under the caller's exclusive owner lock.
struct Destruction<'a, 'guard> {
    lock: &'a SubjectEncryptorLock,
    owner: &'a SubjectOwnerExclusiveGuard<'guard>,
    stores: Stores<'a>,
    request: KeyDestructionRequestV1,
    names: [SubjectKeyArtifactName; 2],
}

impl Destruction<'_, '_> {
    fn run(mut self) -> Outcome {
        let request = self.request;
        self.stores
            .run(|binding| key_deletion_receipts(binding, &request))
            .and_then(|rows| self.files(&rows).and_then(|()| self.ledger_row(&rows)))
            .and_then(|()| self.verify_clear())
            .and_then(|()| {
                self.stores
                    .run(|binding| complete_key_destruction(binding, request))
                    .map(drop)
            })
    }

    fn owner_id(&self) -> &str {
        self.request.identity.owner_id.as_str()
    }

    const fn epoch(&self) -> u64 {
        self.request.identity.epoch
    }

    /// Nothing of the identity may remain before the tombstone: a file or a
    /// ledger row that appeared after its receipt was confirmed keeps the
    /// identity pending.
    fn verify_clear(&self) -> Outcome {
        let (owner, epoch) = (self.owner_id(), self.epoch());
        Inventory::scan(self.lock)
            .or(Err(RETRY_LATER))
            .and_then(|inventory| {
                require(!inventory.refuses(owner, epoch), UNRECOGNIZED)
                    .and_then(|()| {
                        require(inventory.artifacts(owner, epoch).next().is_none(), MISMATCH)
                    })
                    .and_then(|()| require(!inventory.reserves(owner, epoch), UNRECOGNIZED))
            })
            .and_then(|()| read_ledger(self.lock).ok_or(RETRY_LATER))
            .and_then(|ledger| {
                require(
                    !ledger
                        .rows()
                        .any(|row| row.owner_id == owner && row.epoch == epoch),
                    MISMATCH,
                )
            })
    }

    /// The wrap and the binding: inventory first, then each kind that is not
    /// yet confirmed.
    fn files(&mut self, rows: &[SubjectKeyDeletionRowV1]) -> Outcome {
        let todo: Vec<_> = self
            .names
            .iter()
            .map(|name| (name.clone(), of_kind(rows, receipt_kind(name.kind()))))
            .filter(|(_, kind_rows)| !is_done(kind_rows))
            .collect();
        if todo.is_empty() {
            return Ok(());
        }
        // Only entries that name this identity can fail it, so one stray
        // entry never blocks the other identities.
        Inventory::scan(self.lock)
            .or(Err(RETRY_LATER))
            .and_then(|inventory| {
                require(
                    !inventory.refuses(self.owner_id(), self.epoch()),
                    UNRECOGNIZED,
                )
                .and_then(|()| self.matched(&inventory))
                .and_then(|matched| {
                    todo.iter()
                        .try_for_each(|(name, kind_rows)| self.file_kind(name, kind_rows, &matched))
                })
            })
    }

    /// Every file whose contents name the identity, under any name except the
    /// identity's own reserved name of the other kind.
    fn matched(&self, inventory: &Inventory) -> Outcome<Vec<Matched>> {
        inventory
            .artifacts(self.owner_id(), self.epoch())
            .map(|artifact| {
                let kind = artifact.parsed.kind();
                require(
                    !self.reserved_for_other_kind(&artifact.name, kind),
                    UNRECOGNIZED,
                )
                .map(|()| (kind, artifact.name.clone(), artifact.file_id))
            })
            .collect()
    }

    /// Whether `file` is the reserved name of this identity for a kind other
    /// than `kind`.
    fn reserved_for_other_kind(&self, file: &[u8], kind: SubjectKeyArtifactKind) -> bool {
        SubjectKeyArtifactName::parse(file).is_some_and(|(reserved, _)| {
            reserved.owner_id() == self.owner_id()
                && reserved.epoch() == self.epoch()
                && reserved.kind() != kind
        })
    }

    /// Delete the files of one kind between their receipts: the two reserved
    /// names and every other file that holds a key of this kind.
    fn file_kind(
        &mut self,
        name: &SubjectKeyArtifactName,
        rows: &[SubjectKeyDeletionRowV1],
        matched: &[Matched],
    ) -> Outcome {
        let (lock, owner, kind) = (self.lock, self.owner, name.kind());
        let reserved = [name.canonical().into_bytes(), name.temporary().into_bytes()];
        let others: Vec<Vec<u8>> = matched
            .iter()
            .filter(|(found, file, _)| *found == kind && !reserved.contains(file))
            .map(|(_, file, _)| file.clone())
            .collect();
        lock.begin_subject_key_artifact_deletion(owner, name, &others)
            .map_err(begin_failure)
            .and_then(|deletion| {
                let observed = deletion.observations();
                let identities: Vec<Vec<u8>> = observed.iter().map(file_identity).collect();
                let names_agree = reserved.iter().all(|file| {
                    matched
                        .iter()
                        .any(|(found, name, _)| *found == kind && name == file)
                        == observed.iter().any(|observation| observation.name == *file)
                });
                require(names_agree, UNRECOGNIZED)
                    .and_then(|()| require(unchanged(matched, kind, observed), UNRECOGNIZED))
                    .and_then(|()| {
                        self.settle(receipt_kind(kind), rows, &identities, || {
                            deletion
                                .finish()
                                .or(Err(RETRY_LATER))
                                .map(|()| FILE_ABSENCE_EVIDENCE.to_vec())
                        })
                    })
            })
    }

    /// The SNL1 row, replaced out of the ledger when it is not yet confirmed.
    ///
    /// A `Started` row whose ledger row is already gone is replaced again, so
    /// that the evidence is always the digest of bytes this step wrote and read
    /// back.
    fn ledger_row(&mut self, rows: &[SubjectKeyDeletionRowV1]) -> Outcome {
        let kind = SubjectKeyDeletionArtifactV1::Snl1Row;
        let kind_rows = of_kind(rows, kind);
        if is_done(&kind_rows) {
            return Ok(());
        }
        let lock = self.lock;
        let (owner, epoch) = (self.owner_id().to_owned(), self.epoch());
        read_ledger(lock).ok_or(RETRY_LATER).and_then(|ledger| {
            let observed: Vec<Vec<u8>> = ledger
                .rows()
                .find(|row| row.owner_id == owner && row.epoch == epoch)
                .map(SubjectNonceLedgerRowV1::identity_key)
                .into_iter()
                .collect();
            let replace = !observed.is_empty()
                || kind_rows
                    .iter()
                    .any(|row| row.artifact_identity != ABSENT_AT_START_IDENTITY);
            self.settle(kind, &kind_rows, &observed, || {
                if replace {
                    without(lock, &ledger, &owner, epoch)
                } else {
                    Ok(Vec::new())
                }
            })
        })
    }

    /// Commit the `Started` receipts the recorded state still needs, run
    /// `act`, then confirm every receipt that is not confirmed yet.
    fn settle(
        &mut self,
        kind: SubjectKeyDeletionArtifactV1,
        rows: &[SubjectKeyDeletionRowV1],
        observed: &[Vec<u8>],
        act: impl FnOnce() -> Outcome<Vec<u8>>,
    ) -> Outcome {
        let request = self.request;
        // The absent-at-start evidence depends only on the identity and the
        // kind, so a resumed run records what the first run would have.
        let absent_evidence =
            absent_at_start_evidence(self.owner_id(), self.epoch(), evidence_kind(kind));
        plan(rows, observed).and_then(|plan| {
            plan.start
                .iter()
                .try_for_each(|identity| {
                    self.stores.run(|binding| {
                        record_key_deletion_started(binding, &request, kind, identity)
                    })
                })
                .and_then(|()| act())
                .and_then(|evidence| {
                    plan.confirm.iter().try_for_each(|identity| {
                        let evidence = if identity.as_slice() == ABSENT_AT_START_IDENTITY {
                            absent_evidence.as_slice()
                        } else {
                            &evidence
                        };
                        self.stores
                            .run(|binding| {
                                confirm_key_deletion(binding, &request, kind, identity, evidence)
                            })
                            .map(drop)
                    })
                })
        })
    }
}

/// Which receipts to commit around one artifact kind's deletion.
struct Plan {
    /// The identities that still need a `Started` receipt.
    start: Vec<Vec<u8>>,
    /// The identities that need `Confirmed` once the deletion is durable.
    confirm: Vec<Vec<u8>>,
}

/// Decide the receipts of one kind from its recorded rows and the identities
/// still present.
///
/// A recorded identity that is no longer present was deleted by an interrupted
/// run and is confirmed. A present identity that was never recorded is new
/// unless some recorded identity is gone, which means the file was replaced.
/// A kind with no row and nothing present records the absent-at-start marker.
fn plan(rows: &[SubjectKeyDeletionRowV1], observed: &[Vec<u8>]) -> Outcome<Plan> {
    let fresh: Vec<Vec<u8>> = observed
        .iter()
        .filter(|identity| rows.iter().all(|row| row.artifact_identity != **identity))
        .cloned()
        .collect();
    let gone = rows
        .iter()
        .any(|row| !observed.contains(&row.artifact_identity));
    require(!gone || fresh.is_empty(), MISMATCH).map(|()| {
        let start = if rows.is_empty() && observed.is_empty() {
            vec![ABSENT_AT_START_IDENTITY.to_vec()]
        } else {
            fresh
        };
        let confirm = start
            .iter()
            .cloned()
            .chain(
                rows.iter()
                    .filter(|row| row.state == SubjectKeyDeletionStateV1::Started)
                    .map(|row| row.artifact_identity.clone()),
            )
            .collect();
        Plan { start, confirm }
    })
}

fn of_kind(
    rows: &[SubjectKeyDeletionRowV1],
    kind: SubjectKeyDeletionArtifactV1,
) -> Vec<SubjectKeyDeletionRowV1> {
    rows.iter()
        .filter(|row| row.artifact == kind)
        .cloned()
        .collect()
}

/// Whether the kind has rows and every one is confirmed.
fn is_done(rows: &[SubjectKeyDeletionRowV1]) -> bool {
    !rows.is_empty()
        && rows
            .iter()
            .all(|row| matches!(row.state, SubjectKeyDeletionStateV1::Confirmed(_)))
}

fn require(condition: bool, failure: DestructionFailureV1) -> Outcome {
    condition.then_some(()).ok_or(failure)
}

/// The SNL1 file-id encoding of an observed file.
fn file_identity(observation: &SubjectKeyArtifactObservation) -> Vec<u8> {
    let [device, inode] = observation.file_id;
    SubjectStoreFileIdV1::Linux { device, inode }.snl1_encoding()
}

/// The receipt kind of a wrap or binding name.
const fn receipt_kind(kind: SubjectKeyArtifactKind) -> SubjectKeyDeletionArtifactV1 {
    match kind {
        SubjectKeyArtifactKind::Wrap => SubjectKeyDeletionArtifactV1::Wrap,
        SubjectKeyArtifactKind::Binding => SubjectKeyDeletionArtifactV1::Binding,
    }
}

/// A file that is not private only an operator can clear; anything else may
/// pass.
const fn begin_failure(error: SubjectKeyArtifactBeginError) -> DestructionFailureV1 {
    match error {
        SubjectKeyArtifactBeginError::NotPrivate => UNRECOGNIZED,
        SubjectKeyArtifactBeginError::Unavailable => RETRY_LATER,
    }
}

/// The artifact kind as the absence evidence names it.
const fn evidence_kind(kind: SubjectKeyDeletionArtifactV1) -> AbsentArtifactKindV1 {
    match kind {
        SubjectKeyDeletionArtifactV1::Wrap => AbsentArtifactKindV1::Wrap,
        SubjectKeyDeletionArtifactV1::Binding => AbsentArtifactKindV1::Binding,
        SubjectKeyDeletionArtifactV1::Snl1Row => AbsentArtifactKindV1::Snl1Row,
    }
}

/// Replace the ledger without any row of the identity, read it back, and
/// return the SHA-256 of the replaced bytes.
fn without(
    lock: &SubjectEncryptorLock,
    ledger: &SubjectNonceLedgerV1,
    owner: &str,
    epoch: u64,
) -> Outcome<Vec<u8>> {
    SubjectNonceLedgerV1::new(
        ledger
            .rows()
            .filter(|row| !(row.owner_id == owner && row.epoch == epoch))
            .cloned(),
    )
    .or(Err(RETRY_LATER))
    .and_then(|smaller| {
        write_ledger(lock, &smaller)
            .or(Err(RETRY_LATER))
            .map(|()| sha256_evidence(smaller.as_bytes()))
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
