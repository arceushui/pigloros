#![cfg(any(test, feature = "test-support"))]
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

const BACKOFF_MILLIS: [u64; 7] = [10, 20, 40, 80, 160, 320, 640];

const FILE_ABSENCE_EVIDENCE: &[u8] = b"ENOENT";

type Matched = (SubjectKeyArtifactKind, Vec<u8>, [u64; 2]);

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

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum DestructionFailureV1 {
    #[error("artifact identity mismatch")]
    ArtifactIdentityMismatch,
    #[error("artifact inventory unrecognized")]
    ArtifactInventoryUnrecognized,
    #[error("destruction pending, retry later")]
    DestructionRetryLater,
    #[error("owner store context quarantined")]
    ContextQuarantined,
    #[error("destruction pending under another authorization")]
    AuthorizationConflict,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DestructionReportV1 {
    pub destroyed: Vec<KeyIdentityV1>,
    pub failed: Vec<(KeyIdentityV1, DestructionFailureV1)>,
}

type Outcome<T = ()> = Result<T, DestructionFailureV1>;

const RETRY_LATER: DestructionFailureV1 = DestructionFailureV1::DestructionRetryLater;
const MISMATCH: DestructionFailureV1 = DestructionFailureV1::ArtifactIdentityMismatch;
const UNRECOGNIZED: DestructionFailureV1 = DestructionFailureV1::ArtifactInventoryUnrecognized;

/// # Errors
/// Returns `DestructionRetryLater` if pending requests cannot be read within the backoff schedule,
/// or `ContextQuarantined` if the store context is quarantined.
pub fn resume_destructions(
    lock: &SubjectEncryptorLock,
    store: &mut QualifiedSqliteStoreV1,
) -> Outcome<DestructionReportV1> {
    resume_with(lock, store, &mut std::thread::sleep)
}

/// # Errors
/// Returns the failure reason if the identity remains `DestructionPending`.
pub fn destroy_identity(
    lock: &SubjectEncryptorLock,
    owner: &SubjectOwnerExclusiveGuard<'_>,
    store: &mut QualifiedSqliteStoreV1,
    request: KeyDestructionRequestV1,
) -> Outcome {
    names_of(&request)
        .and_then(|names| destroy_with(lock, owner, store, request, names, &mut std::thread::sleep))
}

/// # Errors
/// Returns `DestructionRetryLater` if the owner lock is held or store marking fails,
/// `AuthorizationConflict` if destruction is pending under another authorization, or
/// `ContextQuarantined` if the store context is quarantined.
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

struct Stores<'a> {
    store: &'a mut QualifiedSqliteStoreV1,
    sleep: &'a mut dyn FnMut(Duration),
}

#[derive(Debug, PartialEq, Eq)]
enum Step {
    Busy,
    Fail(DestructionFailureV1),
}

impl Stores<'_> {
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

fn failure_of(error: &CoreError) -> DestructionFailureV1 {
    match error {
        CoreError::Storage(message) if message == DESTROY_AUTHORIZATION_CONFLICT => {
            DestructionFailureV1::AuthorizationConflict
        }
        _ => RETRY_LATER,
    }
}

const fn refusal(error: OwnerStoreBindingErrorV1) -> Step {
    match error {
        OwnerStoreBindingErrorV1::Quarantined
        | OwnerStoreBindingErrorV1::Admission(SubjectFieldOwnerReadErrorV1::ContextQuarantined) => {
            Step::Fail(DestructionFailureV1::ContextQuarantined)
        }
        _ => Step::Busy,
    }
}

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

    fn reserved_for_other_kind(&self, file: &[u8], kind: SubjectKeyArtifactKind) -> bool {
        SubjectKeyArtifactName::parse(file).is_some_and(|(reserved, _)| {
            reserved.owner_id() == self.owner_id()
                && reserved.epoch() == self.epoch()
                && reserved.kind() != kind
        })
    }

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

struct Plan {
    start: Vec<Vec<u8>>,
    confirm: Vec<Vec<u8>>,
}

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

fn is_done(rows: &[SubjectKeyDeletionRowV1]) -> bool {
    !rows.is_empty()
        && rows
            .iter()
            .all(|row| matches!(row.state, SubjectKeyDeletionStateV1::Confirmed(_)))
}

fn require(condition: bool, failure: DestructionFailureV1) -> Outcome {
    condition.then_some(()).ok_or(failure)
}

fn file_identity(observation: &SubjectKeyArtifactObservation) -> Vec<u8> {
    let [device, inode] = observation.file_id;
    SubjectStoreFileIdV1::Linux { device, inode }.snl1_encoding()
}

const fn receipt_kind(kind: SubjectKeyArtifactKind) -> SubjectKeyDeletionArtifactV1 {
    match kind {
        SubjectKeyArtifactKind::Wrap => SubjectKeyDeletionArtifactV1::Wrap,
        SubjectKeyArtifactKind::Binding => SubjectKeyDeletionArtifactV1::Binding,
    }
}

const fn begin_failure(error: SubjectKeyArtifactBeginError) -> DestructionFailureV1 {
    match error {
        SubjectKeyArtifactBeginError::NotPrivate => UNRECOGNIZED,
        SubjectKeyArtifactBeginError::Unavailable => RETRY_LATER,
    }
}

const fn evidence_kind(kind: SubjectKeyDeletionArtifactV1) -> AbsentArtifactKindV1 {
    match kind {
        SubjectKeyDeletionArtifactV1::Wrap => AbsentArtifactKindV1::Wrap,
        SubjectKeyDeletionArtifactV1::Binding => AbsentArtifactKindV1::Binding,
        SubjectKeyDeletionArtifactV1::Snl1Row => AbsentArtifactKindV1::Snl1Row,
    }
}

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
