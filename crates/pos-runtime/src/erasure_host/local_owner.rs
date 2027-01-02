//! The host commands used by the Local erasure executor.
//!
//! `LocalErasureExecutorV1` runs every owner effect through these host
//! commands. Each command first proves that it serves a coordinator-dispatched
//! command: the command's obligation and command identity must be a pair of
//! the request's committed active attempt, the command must name that
//! attempt, and its category, target and owner must re-derive the obligation
//! address. Its acknowledgement class is the one whose
//! `CA("ELOWN1", [store_identity, category, ack_class])` names the command's
//! owner. Every owner outcome is then an ELO1 owner result, positive or
//! negative, that [`pos_core::PreparedLocalOwnerEffectV1::new`] assembles
//! with its `effect_digest` derived from the effect it binds, committed
//! with that effect through
//! [`pos_core::ErasureInventoryPersistencePortV1::commit_local_owner_effect`].
//!
//! Only a genuine owner outcome becomes an ELO1. A store that cannot be read
//! or written is a host error: nothing is committed, the host is not
//! poisoned, and the driver runs the command again.
//!
//! A command is held back, with nothing committed, when the key file refuses
//! its key step or a run holds opened data of the request's Timelines, and
//! when it is a disposition or a `timeline-payload` check that waits for a
//! person key that is still to be destroyed. The driver passes over a held
//! command and runs the others.
//!
//! | ack class | effect |
//! |---|---|
//! | `key-registry` | the two key-destruction phases, the tombstone bound to ELO1 |
//! | `artifact-store`, `managed-report` | ELAD1 when the ARD1 row depends on keys and every one is tombstoned, else ELNEG1 `ArtifactDeletionFailed` |
//! | `gateway-revision` | the subject's Gateway revisions and export seals erased in one transaction: ELGR2 over their key and seal sets, else ELNEG1 `ArtifactDeletionFailed` |
//! | `client-cache-signal` | ELCG1 at the attempt's admitted position, once the `gateway-revision` owner has an ELO1 |
//! | `export-recipient` | the ADR-138 recipient-export withdrawal: ELXW1 once withdrawn, else ELNEG1 `ArtifactDeletionFailed` |
//! | `timeline-payload` | after a paged check, ELAD1 (destroyed, structural only) when every row of the Timeline is sealed under a destroyed key of the subject, else ELNEG1 `ArtifactDeletionFailed` |
//! | `host-record` | ELNEG1 `ArtifactDeletionFailed` |
//! | `local-backup-inventory` | ELNEG1 `BackupInventoryIncomplete` |
//! | `local-replica` | once every other owner has an ELO1, the F1 purge outside every fence, then ELRP1 or ELNEG1 |
//!
//! The only transient code is the purge's `ReplicaTimeout`; the Local
//! executor never emits `KeyRegistryUnavailable`.

use pos_core::{
    deletion_receipt, local_erasure_export_seals_v1, local_erasure_gateway_revision_keys_v1,
    local_erasure_gateway_revisions_target_v1, local_erasure_key_digest_v1,
    local_erasure_owner_ref_v1, local_erasure_subject_v1, EntityId, ErasedSubjectContentV1,
    ErasureArtifactClassV1, ErasureDestructionCommandV1, ErasureErrorV1, ErasureHostErrorV1,
    ErasureInventoryCategoryV1, ErasureObligationInputV1, ErasureObligationV1,
    ErasureOwnerCommandV1, ErasureOwnerResultV1, ErasurePersistencePortV1,
    ErasureProtectedOperationV1, ErasureRecordedAttemptReadV1, ErasureRecordedProgressV1,
    ErasureRecordedScopeReadV1, ErasureRecoveryLimitsV1, ErasureReferenceV1, ErasureReplayClaimV1,
    ErasureRequestV1, ErasureRequiredTargetV1, ErasureRetryAdmissionV1, ErasureScopeCommitmentV1,
    ErasureScopeExtensionV1, EventStore, ExportSealErasureHostV1, ExportSealErrorV1,
    ExportSealStateV1, GatewayRevisionErasureHostV1, GatewayRevisionErrorV1, GatewayRevisionKeyV1,
    GatewayRevisionStateV1, Hash, KeyDestructionRequestV1, KeyIdentityV1, KeyRegistryStateV1,
    LocalErasureArtifactDispositionV1, LocalErasureAuthorizationV1, LocalErasureCacheGenerationV1,
    LocalErasureGatewayRevisionsV1, LocalErasureNegativeResultV1, LocalErasureOwnerResultV1,
    LocalErasureRedactionV1, LocalErasureReplicaPurgeV1, LocalOwnerEffectV1,
    LocalOwnerResultBindingV1, PreparedLocalOwnerEffectV1, ResidentHolderV1,
    ResidentKeyAssignmentV1, ResidentKeyFilePortV1, ResidentKeyRowV1, ResidentKeyStateV1,
    ResidentKeyStoreErrorV1, ResidentPersonKeyRemovalV1, TimelineId,
    EXPORT_SEALS_PER_SUBJECT_MAX_V1, GATEWAY_REVISION_ERASURE_MAX_V1,
};

use super::{
    map_erasure_error,
    person_data::{person_keys_destroyed, OpenedDataHoldsV1},
    ErasureCommandSenderV1, ErasureHostStore, LocalErasurePreparationV1, LocalOwnerRunV1,
};
use crate::erasure_authority_view::{ErasureAuthorityReadViewV1, VIEW_LIST_MAX};

mod recipient_export;
pub(super) mod timeline_payload;

#[cfg(test)]
pub(super) use recipient_export::resolved_export;
pub(super) use recipient_export::ExportPublicationsV1;
use recipient_export::{recorded_withdrawals, withdrawal_bound, RecordedWithdrawalV1};

use ErasureInventoryCategoryV1::{Artifact, Backup, Key, Replica};

/// The owner work of one acknowledgement class.
#[derive(Clone, Copy, Eq, PartialEq)]
enum OwnerWorkV1 {
    /// ARD1 redaction after its key dependencies are destroyed.
    Disposition,
    /// The client-cache redaction generation.
    CacheGeneration,
    /// A class with no destruction primitive: always this permanent code.
    Refused(ErasureErrorV1),
    /// The two-phase key destruction.
    KeyDestruction,
    /// The F1 local-replica purge.
    ReplicaPurge,
    /// The ADR-138 recipient-export withdrawal.
    RecipientExportWithdrawal,
    /// The erasure of the subject's Gateway revisions.
    GatewayRevisionErasure,
    /// The paged check of one Timeline's stored content.
    TimelinePayload,
}

/// Every acknowledgement class of the compiled ELP1 with its category and
/// owner work (ADR-136 §5, *Acknowledgement classes*).
const LOCAL_OWNER_WORK: [(ErasureInventoryCategoryV1, &str, OwnerWorkV1); 10] = [
    (Artifact, "artifact-store", OwnerWorkV1::Disposition),
    (
        Artifact,
        "client-cache-signal",
        OwnerWorkV1::CacheGeneration,
    ),
    (
        Artifact,
        "export-recipient",
        OwnerWorkV1::RecipientExportWithdrawal,
    ),
    (
        Artifact,
        "gateway-revision",
        OwnerWorkV1::GatewayRevisionErasure,
    ),
    (
        Artifact,
        "host-record",
        OwnerWorkV1::Refused(ErasureErrorV1::ArtifactDeletionFailed),
    ),
    (Artifact, "managed-report", OwnerWorkV1::Disposition),
    (Artifact, "timeline-payload", OwnerWorkV1::TimelinePayload),
    (Key, "key-registry", OwnerWorkV1::KeyDestruction),
    (Replica, "local-replica", OwnerWorkV1::ReplicaPurge),
    (
        Backup,
        "local-backup-inventory",
        OwnerWorkV1::Refused(ErasureErrorV1::BackupInventoryIncomplete),
    ),
];

/// Every negative code the Local executor commits.
const NEGATIVE_CODES: [ErasureErrorV1; 5] = [
    ErasureErrorV1::ArtifactDeletionFailed,
    ErasureErrorV1::BackupInventoryIncomplete,
    ErasureErrorV1::KeyDestructionFailed,
    ErasureErrorV1::ReplicaTimeout,
    ErasureErrorV1::ReplicaNegativeAcknowledgement,
];

/// A request's committed ERSC1 and its ERSE1 chain.
type RecordedScopeV1 = (ErasureScopeCommitmentV1, Vec<ErasureScopeExtensionV1>);

/// One acknowledgement class of the store: its category, owner reference
/// and work.
type StoreOwnerV1 = (ErasureInventoryCategoryV1, ErasureReferenceV1, OwnerWorkV1);

/// One effect the Local executor can commit for a command, with its
/// outcome.
type CandidateEffectV1 = (
    Option<ErasureErrorV1>,
    Result<LocalOwnerEffectV1, ErasureErrorV1>,
);

/// The order owners of one attempt run in: keys first, so an artifact
/// whose keys the attempt destroys is then redacted; among the artifact
/// owners the `gateway-revision` owner first and the cache signal last
/// ([`owner_tier`]); the single local replica last, after every other owner
/// of the request (F1).
const fn execution_rank(category: ErasureInventoryCategoryV1) -> u8 {
    match category {
        Key => 0,
        Artifact => 1,
        Backup => 2,
        Replica => 3,
    }
}

/// The position of `owner` among the owners of one category: the revision
/// erasure first, the cache signal last, every other owner between them.
fn owner_tier(owners: &[StoreOwnerV1], owner: ErasureReferenceV1) -> u8 {
    owners
        .iter()
        .find(|(_, candidate, _)| *candidate == owner)
        .map_or(1, |(_, _, work)| match work {
            OwnerWorkV1::GatewayRevisionErasure => 0,
            OwnerWorkV1::CacheGeneration => 2,
            OwnerWorkV1::Disposition
            | OwnerWorkV1::RecipientExportWithdrawal
            | OwnerWorkV1::TimelinePayload
            | OwnerWorkV1::Refused(_)
            | OwnerWorkV1::KeyDestruction
            | OwnerWorkV1::ReplicaPurge => 1,
        })
}

impl ErasureCommandSenderV1<'_> {
    /// The dispatch outbox of `request`: one [`ErasureOwnerCommandV1`] for
    /// each obligation of its committed active attempt that has no
    /// acknowledgement in that attempt yet, keys first and the local
    /// replica last, otherwise in the attempt's obligation order.
    ///
    /// The coordinator commits the attempt and its outbox intents before it
    /// dispatches them (ADR-136 §6), so after a crash this read is what the
    /// executor replays. It is the complete core recovery of the request
    /// (`recorded_progress`) under the host's own verifiers; nothing is
    /// written. A request without a manifest or without an active attempt
    /// has an empty outbox.
    ///
    /// # Errors
    /// Returns a payload-free stale-generation, recovery or authorization
    /// error; a host without an authority composition is
    /// [`ErasureHostErrorV1::AuthorizationDenied`].
    pub fn dispatched_owner_commands(
        &mut self,
        request: ErasureReferenceV1,
    ) -> Result<Vec<ErasureOwnerCommandV1>, ErasureHostErrorV1> {
        self.recorded_local_progress(request).and_then(|progress| {
            let mut commands =
                progress.map_or_else(Vec::new, |progress| outbox(request, &progress));
            store_owners(self.host.store.host_store()).map(|owners| {
                commands.sort_by_key(|command| {
                    (
                        execution_rank(command.destruction.category),
                        owner_tier(&owners, command.destruction.owner),
                    )
                });
                commands
            })
        })
    }

    /// Destroy the key of one `key-registry` command (ADR-136 §4a).
    ///
    /// The command runs under the protected-append fence of the store's
    /// Erasure Host Timeline, `ELHT1` of its erasure store identity, which
    /// the host derives itself; no caller supplies the Timeline. Every
    /// bundle lists it as a host
    /// Timeline, so no erasure ever freezes it. Inside that one fence it
    /// commits two transactions: the pending destruction of `identity`, then
    /// its tombstone together with the positive ELO1 through
    /// `commit_local_owner_effect`. The destruction request's
    /// `authorization_digest` is the command identity `CA(request, target)`,
    /// and the tombstone's deletion receipt is the key registry's
    /// request-bound `deletion_receipt`, which the ELO1 binds as its effect.
    ///
    /// A key with a person key row is a person key. Its row and its registry
    /// record change together in both transactions, and between them the key
    /// file step of [`super::ErasureExecutionHostV1::bind_resident_key_file`] takes
    /// it out of its key file. Without that step the command is refused
    /// before it writes anything, and a step that did not succeed leaves the
    /// key pending. While a run holds opened data of a Timeline of the
    /// request, the step isn't tried and the key stays pending too.
    ///
    /// A crash between the transactions leaves the pending destruction; the
    /// next run of the same command finds it and completes it. A person key
    /// that is pending under another command or a start is finished too,
    /// under the authorization that its record has. A key the
    /// registry already tombstoned, under any authorization, yields a
    /// positive ELO1 bound to that tombstone's existing receipt, committed
    /// only while the registry still holds it, so a repeat is idempotent. A
    /// key without registered private material, or one without a person key
    /// row whose pending phase the registry refuses (another authorization is
    /// pending), is the permanent negative `KeyDestructionFailed`.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::Conflict`] unless `command` is a dispatched
    /// `key-registry` command of the request's active attempt whose target
    /// is `identity`'s key; the payload-free error of a store identity that
    /// cannot be read, or the fence error when the Erasure Host Timeline is
    /// unavailable; [`ErasureHostErrorV1::AdapterFailure`]
    /// or another payload-free error when the registry or a person key row
    /// cannot be read or written, or when the key file step is missing or did
    /// not succeed, which commits no owner result.
    pub fn destroy_key_for_erasure(
        &mut self,
        command: &ErasureOwnerCommandV1,
        identity: KeyIdentityV1,
    ) -> Result<ErasureOwnerResultV1, ErasureHostErrorV1> {
        self.key_destruction(command, identity)
            .and_then(|result| result.ok_or(ErasureHostErrorV1::AdapterFailure))
    }

    /// Give `use_store` the resident key rows of the host's store, inside the
    /// Erasure Host Timeline fence. It must not call the host.
    ///
    /// # Errors
    /// Returns a payload-free host error for a stale sender, a store without
    /// an erasure store identity or a refused fence.
    pub fn with_resident_key_store<T>(
        &mut self,
        mut use_store: impl FnMut(&mut dyn pos_core::ResidentKeyStorePortV1) -> T,
    ) -> Result<T, ErasureHostErrorV1> {
        self.host
            .ensure_generation(self.generation)
            .and_then(|()| self.local_erasure_host_timeline())
            .and_then(|host_timeline| {
                self.host.with_store_fence(
                    self.generation,
                    host_timeline,
                    ErasureProtectedOperationV1::Append,
                    |store| Ok(use_store(store.resident_key_store())),
                )
            })
    }

    /// Assign `actor` the person key `key_id`, unless an erasure holds the actor's subject.
    ///
    /// One command reads the store's highest time, asks the erasure authority
    /// about the subject and assigns, so no erasure freezes in between.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::Conflict`] while an erasure holds the subject,
    /// [`ErasureHostErrorV1::AdapterFailure`] when the store can't be read or
    /// refuses the assignment, the payload-free error of an authority view
    /// that cannot be built, and the errors of
    /// [`Self::with_resident_key_store`].
    pub fn assign_resident_person_key(
        &mut self,
        key_id: [u8; 16],
        actor: EntityId,
        material_digest: Hash,
    ) -> Result<(), ErasureHostErrorV1> {
        self.with_resident_key_store(|store| store.resident_highest_time())
            .and_then(|read| read.map_err(|_| ErasureHostErrorV1::AdapterFailure))
            .and_then(|highest| self.refuse_held_subject(actor).map(|()| highest))
            .and_then(|highest| {
                self.with_resident_key_store(|store| {
                    store.assign_resident_person_key(key_id, actor, material_digest, highest)
                })
            })
            .and_then(|assigned| {
                assigned
                    .map(drop)
                    .map_err(|_| ErasureHostErrorV1::AdapterFailure)
            })
    }

    /// The row of the key that `assignment` names, if it has one that is not
    /// destroyed, unless an erasure holds the subject whose words or memories
    /// it is for. An active row is told ahead of a pending one.
    ///
    /// # Errors
    /// As [`Self::active_resident_person_key`].
    pub fn resident_room_key(
        &mut self,
        assignment: ResidentKeyAssignmentV1,
    ) -> Result<Option<ResidentKeyRowV1>, ErasureHostErrorV1> {
        assignment
            .person()
            .map_or(Ok(()), |person| self.refuse_held_subject(person))
            .and_then(|()| {
                self.with_resident_key_store(|store| {
                    let holder = assignment.holder();
                    let active = store.resident_keys(holder, ResidentKeyStateV1::Active)?;
                    let pending =
                        store.resident_keys(holder, ResidentKeyStateV1::DestructionPending)?;
                    Ok::<_, ResidentKeyStoreErrorV1>(
                        active
                            .into_iter()
                            .chain(pending)
                            .find(|row| row.assignment == assignment),
                    )
                })
            })
            .and_then(|read| read.map_err(|_| ErasureHostErrorV1::AdapterFailure))
    }

    /// Assign the key `key_id` of a room, unless an erasure holds the subject
    /// whose words or memories it is for.
    ///
    /// As [`Self::assign_resident_person_key`], one command reads the store's
    /// highest time, asks about the subject and assigns. The inner error is
    /// the store's refusal.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::Conflict`] while an erasure holds the subject,
    /// [`ErasureHostErrorV1::AdapterFailure`] when the store can't be read,
    /// the payload-free error of an authority view that cannot be built, and
    /// the errors of [`Self::with_resident_key_store`].
    pub fn assign_resident_room_key(
        &mut self,
        key_id: [u8; 16],
        assignment: ResidentKeyAssignmentV1,
        kept_out_of_copy: bool,
    ) -> Result<Result<(), ResidentKeyStoreErrorV1>, ErasureHostErrorV1> {
        self.with_resident_key_store(|store| store.resident_highest_time())
            .and_then(|read| read.map_err(|_| ErasureHostErrorV1::AdapterFailure))
            .and_then(|highest| {
                assignment
                    .person()
                    .map_or(Ok(()), |person| self.refuse_held_subject(person))
                    .map(|()| highest)
            })
            .and_then(|highest| {
                self.with_resident_key_store(|store| {
                    store.assign_resident_key(key_id, assignment, kept_out_of_copy, highest)
                })
            })
    }

    /// The id and epoch of `actor`'s active person key, if they have one,
    /// unless an erasure holds the actor's subject.
    ///
    /// One command asks about the subject and reads the key, so no erasure
    /// freezes in between.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::Conflict`] while an erasure holds the subject,
    /// [`ErasureHostErrorV1::AdapterFailure`] when the store can't be read,
    /// the payload-free error of an authority view that cannot be built, and
    /// the errors of [`Self::with_resident_key_store`].
    pub fn active_resident_person_key(
        &mut self,
        actor: EntityId,
    ) -> Result<Option<([u8; 16], u64)>, ErasureHostErrorV1> {
        self.refuse_held_subject(actor)
            .and_then(|()| {
                self.with_resident_key_store(|store| {
                    store.resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)
                })
            })
            .and_then(|read| read.map_err(|_| ErasureHostErrorV1::AdapterFailure))
            .map(|rows| {
                rows.iter().find_map(|row| match row.assignment {
                    ResidentKeyAssignmentV1::PersonData { person, epoch } if person == actor => {
                        Some((row.key_id, epoch))
                    }
                    _ => None,
                })
            })
    }

    /// `Conflict` while an erasure holds `actor`'s subject. Only a Local
    /// composition admits an erasure of a Gateway subject.
    fn refuse_held_subject(&mut self, actor: EntityId) -> Result<(), ErasureHostErrorV1> {
        self.host
            .local_submission
            .as_ref()
            .map(|binding| binding.preparation.clone())
            .map_or(Ok(false), |preparation| {
                self.host.ready_state().and_then(|(_, _, installed)| {
                    self.with_local_view(installed, |view| {
                        subject_held(preparation.as_ref(), view, actor)
                    })
                })
            })
            .and_then(|held| (!held).then_some(()).ok_or(ErasureHostErrorV1::Conflict))
    }

    /// [`Self::destroy_key_for_erasure`], which is `None` when the key file
    /// refused the key step.
    fn key_destruction(
        &mut self,
        command: &ErasureOwnerCommandV1,
        identity: KeyIdentityV1,
    ) -> Result<Option<ErasureOwnerResultV1>, ErasureHostErrorV1> {
        let key_file = self.host.resident_key_file.clone();
        let opened = self.host.opened_data.clone();
        self.host
            .ensure_generation(self.generation)
            .and_then(|()| self.local_erasure_host_timeline())
            .and_then(|host_timeline| {
                self.host.with_store_fence(
                    self.generation,
                    host_timeline,
                    ErasureProtectedOperationV1::Append,
                    |store| {
                        Ok(destroyed_key(
                            store,
                            (key_file.as_deref(), &opened),
                            command,
                            identity,
                        ))
                    },
                )
            })
            .and_then(std::convert::identity)
    }

    /// Withdraw the recipient export one `export-recipient` command targets
    /// (ADR-138 §5).
    ///
    /// Like [`Self::destroy_key_for_erasure`], the command runs under the
    /// protected-append fence of the store's Erasure Host Timeline, `ELHT1`
    /// of its erasure store identity, which the host derives itself. Inside
    /// that one fence it resolves the command's `ELXR1` target to its
    /// publication through the request's effective scope Timelines, with the
    /// publications this sender scanned once for that scope, then runs
    /// T1, the owner step with T2, and T3 through
    /// `commit_local_owner_effect` (§7):
    ///
    /// - a target that names no publication, a T1 error, a capture that
    ///   failed (no custody, a missing or an unsafe object) or a failed owner
    ///   step is the permanent negative `ArtifactDeletionFailed`;
    /// - an already withdrawn publication commits a positive ELO1 of this
    ///   command bound to the recorded ELXW1;
    /// - otherwise the ELXW1 of this command over the deleted objects'
    ///   captured binding commits with its positive ELO1.
    ///
    /// Every step is idempotent, so a re-run after a crash completes the
    /// withdrawal, and a re-run after a committed positive ELO1 commits the
    /// same bytes again.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::Conflict`] unless `command` is a dispatched
    /// `export-recipient` command of the request's active attempt; the
    /// payload-free error of a store identity that cannot be read, or the
    /// fence error when the Erasure Host Timeline is unavailable; otherwise
    /// a payload-free error when no owner result could be made durable.
    pub fn withdraw_recipient_export_for_erasure(
        &mut self,
        command: &ErasureOwnerCommandV1,
    ) -> Result<ErasureOwnerResultV1, ErasureHostErrorV1> {
        self.host
            .ensure_generation(self.generation)
            .and_then(|()| self.local_erasure_host_timeline())
            .and_then(|host_timeline| {
                let publications = &mut self.export_publications;
                self.host.with_store_fence(
                    self.generation,
                    host_timeline,
                    ErasureProtectedOperationV1::Append,
                    |store| {
                        Ok(recipient_export::withdrawn_export(
                            store,
                            command,
                            publications,
                        ))
                    },
                )
            })
            .and_then(std::convert::identity)
    }

    /// Erase the Gateway revisions and export seals of the request's subject,
    /// the work of one `gateway-revision` command.
    ///
    /// The command's target must be the `ELGRT1` target of the subject the
    /// request's ERQ1 names. The subject's revision keys and seal IDs, erased
    /// ones included, are read once and erased in one all-or-nothing store
    /// transaction; the ELGR2 over both sets commits with the positive ELO1.
    /// A run after a crash, or after they were erased, erases nothing more and
    /// commits the same ELGR2 again. A set the store reports as invalid or
    /// over the 4,096 bound is the permanent negative
    /// `ArtifactDeletionFailed`; a store that cannot be read or written is a
    /// host error and commits no owner result.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::Conflict`] unless `command` is a dispatched
    /// `gateway-revision` command of the request's active attempt whose
    /// target is the request's subject target; otherwise a payload-free
    /// host error when no owner result could be made durable.
    pub fn erase_gateway_revisions_for_erasure(
        &mut self,
        command: &ErasureOwnerCommandV1,
    ) -> Result<ErasureOwnerResultV1, ErasureHostErrorV1> {
        self.host
            .ensure_generation(self.generation)
            .and_then(|()| owner_work(self.host.store.host_store(), command))
            .and_then(|(work, _)| {
                (work == OwnerWorkV1::GatewayRevisionErasure)
                    .then_some(())
                    .ok_or(ErasureHostErrorV1::Conflict)
            })
            .and_then(|()| erased_revisions(self.host.store.host_store(), command))
    }

    /// Purge what an attempt's erasures have left in the database file, while
    /// its `local-replica` command still waits for a refused key step. It
    /// runs outside every fence and writes no owner result and no record, so
    /// it can be repeated; the `local-replica` command purges again.
    ///
    /// # Errors
    /// A payload-free host error when the host is stale or the purge fails.
    pub(crate) fn purge_erased_residue(&mut self) -> Result<(), ErasureHostErrorV1> {
        self.host.ensure_generation(self.generation).and_then(|()| {
            self.host
                .store
                .host_store()
                .purge_local_replica_residue()
                .map_err(map_erasure_error)
        })
    }

    /// Run one store command of the owner work of one dispatched command;
    /// `LocalErasureExecutorV1` is the only caller. It ends in the command's
    /// owner result, or held back with nothing committed for it, or, for a
    /// `timeline-payload` check with pages left, unfinished.
    ///
    /// A `key-registry` command whose target names no registered key is the
    /// permanent negative `KeyDestructionFailed`; every other key command
    /// runs [`Self::destroy_key_for_erasure`]. An `export-recipient` command
    /// runs [`Self::withdraw_recipient_export_for_erasure`]. A
    /// `local-replica` command runs only once every other obligation of the
    /// attempt has a retained ELO1 (F1), an ELXW1 positive included.
    ///
    /// A key command whose key step the key file refuses is held back, and
    /// leaves its key pending destruction. While it is, so are the local
    /// replica and every artifact disposition that depends on that key, and
    /// every `timeline-payload` check while it is a person key.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::Conflict`] for a command that is not
    /// dispatched in the request's active attempt, or a `local-replica`
    /// command that comes before another owner of the attempt; otherwise a
    /// payload-free host error when no owner result could be made durable.
    pub(crate) fn execute_local_owner(
        &mut self,
        command: &ErasureOwnerCommandV1,
    ) -> Result<LocalOwnerRunV1, ErasureHostErrorV1> {
        self.host
            .ensure_generation(self.generation)
            .and_then(|()| owner_work(self.host.store.host_store(), command))
            .and_then(|(work, active)| match work {
                OwnerWorkV1::KeyDestruction => self
                    .registered_key_destruction(command)
                    .map(LocalOwnerRunV1::from),
                OwnerWorkV1::RecipientExportWithdrawal => self
                    .withdraw_recipient_export_for_erasure(command)
                    .map(LocalOwnerRunV1::Ran),
                OwnerWorkV1::ReplicaPurge => self
                    .replica_purge(command, &active)
                    .map(LocalOwnerRunV1::from),
                OwnerWorkV1::TimelinePayload => timeline_payload::run(
                    self.host.store.host_store(),
                    &mut self.host.payload_checks,
                    command,
                    &active,
                ),
                other => self
                    .artifact_owner_result(other, command, &active)
                    .map(LocalOwnerRunV1::from),
            })
    }

    /// The `local-replica` purge: held back while a key of the attempt
    /// waits for its key step, and run only once every other owner has an
    /// owner result.
    fn replica_purge(
        &mut self,
        command: &ErasureOwnerCommandV1,
        active: &ErasureRetryAdmissionV1,
    ) -> Result<Option<ErasureOwnerResultV1>, ErasureHostErrorV1> {
        let limits = self.host.recovery_limits;
        let store = self.host.store.host_store();
        awaits_key(store, command, active, |_| true).and_then(|awaits| {
            if awaits {
                Ok(None)
            } else {
                others_executed(store, command, active, limits)
                    .and_then(|()| purged_replica(store, command))
                    .map(Some)
            }
        })
    }

    /// The owner result of the classes with no key command, no replica and
    /// no paged check: the disposition, the revision erasure, the cache signal
    /// and the refused classes.
    fn artifact_owner_result(
        &mut self,
        work: OwnerWorkV1,
        command: &ErasureOwnerCommandV1,
        active: &ErasureRetryAdmissionV1,
    ) -> Result<Option<ErasureOwnerResultV1>, ErasureHostErrorV1> {
        let store = self.host.store.host_store();
        match work {
            OwnerWorkV1::GatewayRevisionErasure => {
                self.erase_gateway_revisions_for_erasure(command).map(Some)
            }
            OwnerWorkV1::CacheGeneration => revisions_executed(store, command, active)
                .and_then(|()| cache_effect(store, command, active))
                .and_then(|effect| committed(store, command, None, effect))
                .map(Some),
            OwnerWorkV1::Refused(error) => negative(store, command, error).map(Some),
            _ => disposition_after_keys(store, command, active),
        }
    }

    /// Re-derive the owner result `owner_result` names before the Local
    /// signer signs it (ADR-136 §5 purpose 1; owner decision of 2026-11-18
    /// on #1431).
    ///
    /// The retained ELO1 must answer a command the request's active attempt
    /// dispatches, rebuilt from its retained obligation, and must be exactly
    /// the ELO1 one of the Local executor's outcomes for that command
    /// assembles: its `effect_digest` is `CA(effect)` of that effect by the
    /// `PreparedLocalOwnerEffectV1` rule, the deletion receipt of the key's
    /// tombstone or the address of its ELAD1, ELCG1, ELNEG1, ELRP1 or ELXW1.
    /// The effect must be committed: the registry holds that tombstone, or
    /// the store holds that exact record. A positive ELXW1 must also be the
    /// recorded disposition of a withdrawn row, re-derived from one snapshot
    /// taken with the command's `ELXR1` target, under ADR-138 §7's signer
    /// rules (`withdrawal_bound`).
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::AuthorizationDenied`] for an ELO1 or obligation
    /// that cannot be read, an ELO1 whose effect digest no committed effect
    /// of its command yields; [`ErasureHostErrorV1::Conflict`] for a command
    /// the active attempt does not dispatch; otherwise the payload-free read
    /// error.
    pub(crate) fn verified_owner_result(
        &mut self,
        owner_result: ErasureReferenceV1,
    ) -> Result<(), ErasureHostErrorV1> {
        let limits = self.host.recovery_limits;
        self.host
            .ensure_generation(self.generation)
            .and_then(|()| bound_command(self.host.store.host_store(), owner_result))
            .and_then(|command| {
                committed_owner_result(self.host.store.host_store(), &command, owner_result, limits)
            })
    }

    /// Destroy the registered key a `key-registry` command targets; a target
    /// that names no registered key is the permanent negative
    /// `KeyDestructionFailed`.
    ///
    /// # Errors
    /// [`ErasureHostErrorV1::AdapterFailure`] when the registry cannot be
    /// read; otherwise as [`Self::destroy_key_for_erasure`].
    fn registered_key_destruction(
        &mut self,
        command: &ErasureOwnerCommandV1,
    ) -> Result<Option<ErasureOwnerResultV1>, ErasureHostErrorV1> {
        let key_digest = command.destruction.target.key_digest;
        loaded_registry(self.host.store.host_store())
            .map(|registry| key_identity(registry.as_ref(), key_digest))
            .and_then(|identity| {
                let Some(identity) = identity else {
                    return negative(
                        self.host.store.host_store(),
                        command,
                        ErasureErrorV1::KeyDestructionFailed,
                    )
                    .map(Some);
                };
                self.key_destruction(command, identity)
            })
    }
}

/// Whether a request of `actor`'s subject holds it on `view`.
fn subject_held(
    preparation: &dyn LocalErasurePreparationV1,
    view: &dyn ErasureAuthorityReadViewV1,
    actor: EntityId,
) -> Result<bool, ErasureErrorV1> {
    preparation.actor_subject(view, actor).map(|subject| {
        view.verified_requests().into_iter().any(|state| {
            state.request().subject() == subject && preparation.holds_subject(view, state)
        })
    })
}

/// The commands of the active attempt in `progress` that have no
/// acknowledgement in that attempt.
fn outbox(
    request: ErasureReferenceV1,
    progress: &ErasureRecordedProgressV1,
) -> Vec<ErasureOwnerCommandV1> {
    progress.active.as_ref().map_or_else(Vec::new, |active| {
        let attempt = active.reference();
        active
            .unresolved_obligations()
            .iter()
            .filter(|obligation| {
                !progress.effective.iter().any(|acknowledgement| {
                    acknowledgement.attempt() == attempt
                        && acknowledgement.obligation() == **obligation
                })
            })
            .filter_map(|reference| {
                progress
                    .obligations
                    .iter()
                    .find(|obligation| obligation.reference() == *reference)
            })
            .map(|obligation| ErasureOwnerCommandV1 {
                request,
                destruction: ErasureDestructionCommandV1::from_obligation(obligation, attempt),
            })
            .collect()
    })
}

/// The key registry, `None` when the store has none.
///
/// # Errors
/// [`ErasureHostErrorV1::AdapterFailure`] when it cannot be read.
fn loaded_registry(
    store: &dyn ErasureHostStore,
) -> Result<Option<KeyRegistryStateV1>, ErasureHostErrorV1> {
    store
        .load_key_registry()
        .ok()
        .ok_or(ErasureHostErrorV1::AdapterFailure)
}

/// The request's committed ERSC1 and ERSE1 chain.
///
/// # Errors
/// [`ErasureHostErrorV1::RecoveryUnavailable`] when it cannot be read or,
/// which a dispatched request never is, is not committed.
fn committed_scope(
    store: &dyn ErasureHostStore,
    request: ErasureReferenceV1,
) -> Result<RecordedScopeV1, ErasureHostErrorV1> {
    store
        .recorded_scope(request)
        .map_err(map_erasure_error)
        .and_then(|scope| scope.ok_or(ErasureHostErrorV1::RecoveryUnavailable))
}

/// The request's effective scope Timelines (ADR-138 §5): its ERSC1
/// Timelines and the child each ERSE1 of its chain adds.
fn effective_timelines(
    commitment: &ErasureScopeCommitmentV1,
    extensions: &[ErasureScopeExtensionV1],
) -> Vec<TimelineId> {
    commitment
        .scope_timeline_ids()
        .iter()
        .copied()
        .chain(
            extensions
                .iter()
                .map(ErasureScopeExtensionV1::child_timeline),
        )
        .collect()
}

/// The effective scope Timelines of the committed `request`.
///
/// # Errors
/// As [`committed_scope`].
fn scope_timelines(
    store: &dyn ErasureHostStore,
    request: ErasureReferenceV1,
) -> Result<Vec<TimelineId>, ErasureHostErrorV1> {
    committed_scope(store, request)
        .map(|(commitment, extensions)| effective_timelines(&commitment, &extensions))
}

/// Whether `active` dispatches `command`: it is the attempt the command
/// names, and it pairs the command's obligation, whose address `obligation`
/// re-derives, with the command identity. `active` is always the active
/// attempt recorded for `command.request` ([`dispatched_admission`]), so
/// the request itself needs no comparison here.
fn dispatches(
    active: &ErasureRetryAdmissionV1,
    command: &ErasureOwnerCommandV1,
    obligation: ErasureReferenceV1,
) -> bool {
    let destruction = command.destruction;
    active.reference() == destruction.provenance
        && obligation == destruction.obligation
        && destruction.command
            == pos_core::destruction_command_reference(command.request, destruction.target)
        && active
            .unresolved_obligations()
            .iter()
            .zip(active.command_identities())
            .any(|pair| pair == (&destruction.obligation, &destruction.command))
}

/// The committed active attempt `command` was dispatched in.
///
/// # Errors
/// [`ErasureHostErrorV1::Conflict`] unless the request has an active
/// attempt that dispatches `command`; otherwise the payload-free read error.
fn dispatched_admission(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
) -> Result<ErasureRetryAdmissionV1, ErasureHostErrorV1> {
    let destruction = command.destruction;
    // A command whose fields do not even form an obligation is not
    // dispatched.
    let obligation = ErasureObligationV1::new(ErasureObligationInputV1 {
        category: destruction.category,
        target: destruction.target,
        owner: destruction.owner,
        command_identity: destruction.command,
    })
    .map(|obligation| obligation.reference())
    .ok();
    store
        .recorded_active_attempt(command.request)
        .map_err(map_erasure_error)
        .and_then(|active| {
            active
                .zip(obligation)
                .filter(|(active, obligation)| dispatches(active, command, *obligation))
                .map(|(active, _)| active)
                .ok_or(ErasureHostErrorV1::Conflict)
        })
}

/// The owner reference and work of every acknowledgement class of the
/// store, derived once per command.
fn store_owners(store: &mut dyn ErasureHostStore) -> Result<Vec<StoreOwnerV1>, ErasureHostErrorV1> {
    store
        .erasure_store_identity()
        .and_then(|identity| identity.ok_or(ErasureErrorV1::PolicyConflict))
        .and_then(|identity| {
            let store_identity = ErasureReferenceV1::from_digest(*identity.as_bytes());
            LOCAL_OWNER_WORK
                .iter()
                .map(|(category, ack_class, work)| {
                    local_erasure_owner_ref_v1(store_identity, u64::from(*category), ack_class)
                        .map(|owner| (*category, owner, *work))
                })
                .collect()
        })
        .map_err(map_erasure_error)
}

/// The owner work of a dispatched `command` and its active attempt.
///
/// The store identity always exists on a composed Local host, whose bundle
/// composition requires it; a store without one owns no class here.
///
/// # Errors
/// [`ErasureHostErrorV1::Conflict`] for a command that is not dispatched or
/// whose owner is no acknowledgement class of this store; otherwise the
/// payload-free read error.
fn owner_work(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
) -> Result<(OwnerWorkV1, ErasureRetryAdmissionV1), ErasureHostErrorV1> {
    let destruction = command.destruction;
    dispatched_admission(store, command).and_then(|active| {
        store_owners(store).and_then(|owners| {
            owners
                .into_iter()
                .find(|(category, owner, _)| {
                    *category == destruction.category && *owner == destruction.owner
                })
                .map(|(_, _, work)| (work, active))
                .ok_or(ErasureHostErrorV1::Conflict)
        })
    })
}

/// The ELO1 binding of `command` with outcome `error`; its effect digest
/// is derived from the effect it is committed with.
const fn owner_binding(
    command: &ErasureOwnerCommandV1,
    error: Option<ErasureErrorV1>,
) -> LocalOwnerResultBindingV1 {
    LocalOwnerResultBindingV1 {
        request: command.request,
        attempt: command.destruction.provenance,
        obligation: command.destruction.obligation,
        command: command.destruction.command,
        owner_ref: command.destruction.owner,
        error,
    }
}

/// Commit `effect` with the ELO1 of `command` and outcome `error` that
/// binds it, in one adapter transaction, and bind that ELO1 to `command`.
fn committed(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    error: Option<ErasureErrorV1>,
    effect: LocalOwnerEffectV1,
) -> Result<ErasureOwnerResultV1, ErasureHostErrorV1> {
    PreparedLocalOwnerEffectV1::new(effect, owner_binding(command, error))
        .and_then(|prepared| {
            ErasureOwnerResultV1::bind(command, prepared.owner_result().canonical_cbor())
                .map(|result| (prepared, result))
        })
        .and_then(|(prepared, result)| store.commit_local_owner_effect(prepared).map(|_| result))
        .map_err(map_erasure_error)
}

/// The ELNEG1 effect of the negative owner result `error` of `command`.
fn negative_effect(
    command: &ErasureOwnerCommandV1,
    error: ErasureErrorV1,
) -> Result<LocalOwnerEffectV1, ErasureErrorV1> {
    LocalErasureNegativeResultV1 {
        command: command.destruction.command,
        owner_ref: command.destruction.owner,
        error,
    }
    .to_canonical_cbor()
    .map(LocalOwnerEffectV1::Negative)
}

/// Commit the negative owner result `error` of `command`.
fn negative(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    error: ErasureErrorV1,
) -> Result<ErasureOwnerResultV1, ErasureHostErrorV1> {
    negative_effect(command, error)
        .map_err(map_erasure_error)
        .and_then(|effect| committed(store, command, Some(error), effect))
}

/// The ELCG1 effect of `command` over the committed ERSC1 `scope` at
/// `generation`.
fn cache_record(
    command: &ErasureOwnerCommandV1,
    scope: ErasureReferenceV1,
    generation: u64,
) -> Result<LocalOwnerEffectV1, ErasureErrorV1> {
    LocalErasureCacheGenerationV1 {
        request: command.request,
        scope_commitment: scope,
        generation,
    }
    .to_canonical_cbor()
    .map(LocalOwnerEffectV1::CacheGeneration)
}

/// The ELAD1 effect of `command`'s artifact with what was done to it.
fn artifact_record(
    command: &ErasureOwnerCommandV1,
    redaction: LocalErasureRedactionV1,
    replay_claim_to: ErasureReplayClaimV1,
) -> Result<LocalOwnerEffectV1, ErasureErrorV1> {
    let target = command.destruction.target;
    LocalErasureArtifactDispositionV1 {
        request: command.request,
        artifact_class: target.artifact_class,
        artifact_digest: target.artifact_digest,
        redaction,
        replay_claim_to,
    }
    .to_canonical_cbor()
    .map(LocalOwnerEffectV1::ArtifactDisposition)
}

/// The ELAD1 effect of `command`: its artifact redacted with its views.
fn disposition_record(
    command: &ErasureOwnerCommandV1,
) -> Result<LocalOwnerEffectV1, ErasureErrorV1> {
    artifact_record(
        command,
        LocalErasureRedactionV1::Redacted,
        ErasureReplayClaimV1::ExactAuthoritativeWithRedactedViews,
    )
}

/// The ELRP1 effect of `command`'s purged replica.
fn purge_record(command: &ErasureOwnerCommandV1) -> Result<LocalOwnerEffectV1, ErasureErrorV1> {
    LocalErasureReplicaPurgeV1 {
        request: command.request,
        command: command.destruction.command,
        replica_id: command.destruction.target.replica_id,
    }
    .to_canonical_cbor()
    .map(LocalOwnerEffectV1::ReplicaPurge)
}

/// The registered key whose ADR-136 key digest is `key_digest`, destroyed
/// or not.
fn key_identity(
    registry: Option<&KeyRegistryStateV1>,
    key_digest: ErasureReferenceV1,
) -> Option<KeyIdentityV1> {
    registry.and_then(|registry| {
        registry
            .key_records()
            .map(|record| record.identity)
            .find(|identity| local_erasure_key_digest_v1(identity) == Ok(key_digest))
    })
}

/// The key destruction of `command` inside the Erasure Host Timeline
/// fence.
///
/// # Errors
/// [`ErasureHostErrorV1::Conflict`] unless `command` is a dispatched
/// `key-registry` command whose target is `identity`'s key; otherwise the
/// payload-free error of a registry or commit that failed.
fn destroyed_key(
    store: &mut dyn ErasureHostStore,
    (key_file, opened): (Option<&dyn ResidentKeyFilePortV1>, &OpenedDataHoldsV1),
    command: &ErasureOwnerCommandV1,
    identity: KeyIdentityV1,
) -> Result<Option<ErasureOwnerResultV1>, ErasureHostErrorV1> {
    owner_work(store, command)
        .and_then(|(work, _)| {
            (work == OwnerWorkV1::KeyDestruction
                && local_erasure_key_digest_v1(&identity)
                    == Ok(command.destruction.target.key_digest))
            .then_some(())
            .ok_or(ErasureHostErrorV1::Conflict)
        })
        .and_then(|()| loaded_registry(store))
        .and_then(|registry| {
            let Some(tombstone) = registry
                .as_ref()
                .and_then(|registry| registry.tombstone(identity))
            else {
                return store
                    .resident_person_key(identity)
                    .ok()
                    .ok_or(ErasureHostErrorV1::AdapterFailure)
                    .and_then(|row| match row {
                        Some(_) => scope_timelines(store, command.request).and_then(|timelines| {
                            let held = opened.ask_to_stop(&timelines, identity.owner_id);
                            person_key_phases(store, (key_file, held), command, identity)
                        }),
                        None => key_phases(store, command, identity, registry).map(Some),
                    });
            };
            committed(
                store,
                command,
                None,
                LocalOwnerEffectV1::ExistingTombstone(Box::new(tombstone)),
            )
            .map(Some)
        })
}

/// The destruction of a person key: its row and record pending, the key out
/// of its key file, then both destroyed together with the ELO1. While `held`,
/// it stops after the first step, as when the key file refuses.
///
/// Every failure is a host error that commits no owner result, so that a
/// repeat of the command finishes the key.
fn person_key_phases(
    store: &mut dyn ErasureHostStore,
    (key_file, held): (Option<&dyn ResidentKeyFilePortV1>, bool),
    command: &ErasureOwnerCommandV1,
    identity: KeyIdentityV1,
) -> Result<Option<ErasureOwnerResultV1>, ErasureHostErrorV1> {
    let authorization = Hash::from_bytes(command.destruction.command.digest());
    // Without the key file step nothing is written.
    key_file
        .ok_or(ErasureHostErrorV1::AdapterFailure)
        .and_then(|key_file| {
            store
                .begin_resident_person_erasure(identity, command.request, authorization)
                .ok()
                .ok_or(ErasureHostErrorV1::AdapterFailure)
                .map(|step| taken_out(key_file, &step.removal, held).then_some(step.destruction))
        })
        .and_then(|removed| {
            // A held or refused key step leaves the key pending.
            removed.map_or(Ok(None), |destruction| {
                let effect = LocalOwnerEffectV1::KeyTombstone {
                    request: Box::new(destruction),
                    deletion_receipt: deletion_receipt(&destruction),
                };
                committed(store, command, None, effect).map(Some)
            })
        })
}

/// Whether the key step took the key out of its key file. While a run holds
/// opened data it isn't tried.
fn taken_out(
    key_file: &dyn ResidentKeyFilePortV1,
    removal: &ResidentPersonKeyRemovalV1,
    held: bool,
) -> bool {
    !held && key_file.remove_person_key(removal).is_ok()
}

/// The two destruction transactions of a key the loaded `registry` has not
/// tombstoned: the pending phase, then the tombstone with its ELO1.
///
/// The registry's own rule, applied to the loaded state, decides the
/// outcome: a key without registered private material, or a pending phase
/// the registry refuses, is the permanent negative `KeyDestructionFailed`.
/// A store that then fails to persist an admitted pending phase is a host
/// error and commits no owner result.
fn key_phases(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    identity: KeyIdentityV1,
    registry: Option<KeyRegistryStateV1>,
) -> Result<ErasureOwnerResultV1, ErasureHostErrorV1> {
    registry
        .and_then(|mut registry| {
            registry
                .key_record(identity)
                .and_then(|record| record.private_material_digest)
                .map(|material| {
                    KeyDestructionRequestV1::new(
                        identity,
                        material,
                        Hash::from_bytes(command.destruction.command.digest()),
                    )
                })
                .filter(|request| registry.begin_key_destruction(*request).is_ok())
        })
        .map_or_else(
            || {
                negative_effect(command, ErasureErrorV1::KeyDestructionFailed)
                    .map(|effect| (Some(ErasureErrorV1::KeyDestructionFailed), effect, None))
            },
            |request| {
                Ok((
                    None,
                    LocalOwnerEffectV1::KeyTombstone {
                        request: Box::new(request),
                        deletion_receipt: deletion_receipt(&request),
                    },
                    Some(request),
                ))
            },
        )
        .map_err(map_erasure_error)
        .and_then(|(error, effect, pending)| {
            pending
                .map_or(Ok(()), |request| {
                    store
                        .begin_key_registry_destruction(request)
                        .map(drop)
                        .ok()
                        .ok_or(ErasureHostErrorV1::AdapterFailure)
                })
                .and_then(|()| committed(store, command, error, effect))
        })
}

/// The key identities the ARD1 row of `target` depends on, when a Timeline
/// of the request's committed scope registers that row.
///
/// A dispatched request's frozen closure already read every registration
/// list of its scope within the 4,096-row bound, so an over-bound or
/// unreadable list is a host error here, never an owner outcome.
fn registered_dependencies(
    store: &dyn ErasureHostStore,
    request: ErasureReferenceV1,
    target: ErasureRequiredTargetV1,
) -> Result<Option<Vec<KeyIdentityV1>>, ErasureHostErrorV1> {
    scope_timelines(store, request)
        .and_then(|timelines| {
            timelines
                .into_iter()
                .map(|timeline| {
                    EventStore::artifact_registrations_for_timeline(store, timeline, VIEW_LIST_MAX)
                        .ok()
                        .ok_or(ErasureHostErrorV1::AdapterFailure)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .map(|rows| {
            rows.into_iter()
                .flatten()
                .find(|row| {
                    row.artifact_class() == target.artifact_class
                        && ErasureReferenceV1::from_digest(*row.artifact_digest().as_bytes())
                            == target.artifact_digest
                })
                .map(|row| {
                    row.registration()
                        .fields()
                        .key_dependencies
                        .iter()
                        .map(|dependency| dependency.identity)
                        .collect()
                })
        })
}

/// Whether a key that `wanted` names is pending destruction and a command of
/// `active` targets it: the key file refused its step, and what needs the
/// key gone waits. A key target's Key and Backup obligations share its digest,
/// and its Key obligation stays unresolved while the key is pending.
fn awaits_key(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    active: &ErasureRetryAdmissionV1,
    wanted: impl Fn(&KeyIdentityV1) -> bool,
) -> Result<bool, ErasureHostErrorV1> {
    loaded_registry(store)
        .map(|registry| {
            registry
                .iter()
                .flat_map(KeyRegistryStateV1::pending_destruction_requests)
                .map(|pending| pending.identity)
                .filter(wanted)
                .filter_map(|identity| local_erasure_key_digest_v1(&identity).ok())
                .collect::<Vec<_>>()
        })
        .and_then(|pending| {
            if pending.is_empty() {
                Ok(false)
            } else {
                other_commands(store, command, active).map(|others| {
                    others
                        .iter()
                        .any(|other| pending.contains(&other.destruction.target.key_digest))
                })
            }
        })
}

/// [`disposition`], held back while a key that the ARD1 row of `command`'s
/// target depends on waits for its key step.
fn disposition_after_keys(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    active: &ErasureRetryAdmissionV1,
) -> Result<Option<ErasureOwnerResultV1>, ErasureHostErrorV1> {
    registered_dependencies(store, command.request, command.destruction.target)
        .map(Option::unwrap_or_default)
        .and_then(|dependencies| {
            awaits_key(store, command, active, |identity| {
                dependencies.contains(identity)
            })
        })
        .and_then(|awaits| {
            if awaits {
                Ok(None)
            } else {
                disposition(store, command).map(Some)
            }
        })
}

/// The `artifact-store` or `managed-report` owner result of `command`.
///
/// It is the positive ELAD1, redacted with its views, only when the ARD1
/// row of the target is registered in the request's committed scope,
/// depends on at least one key, and the key registry has tombstoned every
/// key it depends on: the artifact is then unreadable. A row without any
/// key dependency leaves no destruction evidence, so it is, like a row
/// whose keys survive, the permanent negative `ArtifactDeletionFailed`. An
/// unreadable scope, registration list or registry is a host error.
fn disposition(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
) -> Result<ErasureOwnerResultV1, ErasureHostErrorV1> {
    redactable(store, command).and_then(|redacted| {
        if redacted {
            disposition_record(command)
                .map_err(map_erasure_error)
                .and_then(|effect| committed(store, command, None, effect))
        } else {
            negative(store, command, ErasureErrorV1::ArtifactDeletionFailed)
        }
    })
}

/// Whether the ARD1 row of `command`'s target is registered in the
/// request's committed scope, depends on at least one key, and the key
/// registry has tombstoned every key it depends on, so the artifact is
/// unreadable and its positive ELAD1 is due. The executor's disposition and
/// the signer's re-derivation of a positive ELAD1 share this rule.
///
/// # Errors
/// The payload-free error of an unreadable scope, registration list or
/// registry.
fn redactable(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
) -> Result<bool, ErasureHostErrorV1> {
    registered_dependencies(store, command.request, command.destruction.target).and_then(
        |dependencies| {
            loaded_registry(store).map(|registry| {
                dependencies
                    .zip(registry)
                    .is_some_and(|(dependencies, registry)| {
                        !dependencies.is_empty()
                            && dependencies
                                .iter()
                                .all(|identity| registry.tombstone(*identity).is_some())
                    })
            })
        },
    )
}

/// The owner reference of the `gateway-revision` class of the store.
///
/// # Errors
/// As [`store_owners`].
fn revision_owner(
    store: &mut dyn ErasureHostStore,
) -> Result<Option<ErasureReferenceV1>, ErasureHostErrorV1> {
    store_owners(store).map(|owners| {
        owners
            .into_iter()
            .find(|(_, _, work)| *work == OwnerWorkV1::GatewayRevisionErasure)
            .map(|(_, owner, _)| owner)
    })
}

/// The retained ERQ1 of `request` and the ERAZ1 that authorizes it.
///
/// # Errors
/// The read or decoding error of either.
fn request_authorization(
    store: &dyn ErasureHostStore,
    request: ErasureReferenceV1,
) -> Result<(ErasureRequestV1, LocalErasureAuthorizationV1), ErasureErrorV1> {
    store
        .read_object(request)
        .and_then(|bytes| ErasureRequestV1::from_canonical_cbor(&bytes))
        .and_then(|request| {
            store
                .read_object(request.authorization())
                .and_then(|bytes| LocalErasureAuthorizationV1::from_canonical_cbor(&bytes))
                .map(|authorization| (request, authorization))
        })
}

/// The actor and subject of `command`'s request when the command targets
/// that subject's Gateway revisions, `None` for any other command.
///
/// The ERQ1 and its ERAZ1 are the retained, content-addressed objects the
/// freeze verified; the target must be the `ELGRT1` of the store identity and
/// the subject the ERAZ1's principal and actor derive.
///
/// # Errors
/// The payload-free error of an unreadable request, authorization or store
/// identity.
fn revision_subject(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
) -> Result<Option<(EntityId, ErasureReferenceV1)>, ErasureHostErrorV1> {
    if command.destruction.target.artifact_class != ErasureArtifactClassV1::Export {
        return Ok(None);
    }
    request_authorization(store, command.request)
        .and_then(|(request, authorization)| {
            store
                .erasure_store_identity()
                .and_then(|identity| identity.ok_or(ErasureErrorV1::PolicyConflict))
                .and_then(|identity| {
                    revision_binding(
                        &authorization,
                        request.subject(),
                        ErasureReferenceV1::from_digest(*identity.as_bytes()),
                        command.destruction.target.artifact_digest,
                    )
                })
        })
        .map_err(map_erasure_error)
}

/// The actor and subject `authorization` names, when `subject` is the
/// subject its principal and actor derive and `target` is that subject's
/// `ELGRT1` under `store_identity`.
///
/// # Errors
/// The canonical encoding error of the subject or target.
fn revision_binding(
    authorization: &LocalErasureAuthorizationV1,
    subject: ErasureReferenceV1,
    store_identity: ErasureReferenceV1,
    target: ErasureReferenceV1,
) -> Result<Option<(EntityId, ErasureReferenceV1)>, ErasureErrorV1> {
    local_erasure_subject_v1(authorization.principal_ref, authorization.actor_entity).and_then(
        |derived| {
            local_erasure_gateway_revisions_target_v1(store_identity, derived).map(|expected| {
                (derived == subject && expected == target)
                    .then_some((authorization.actor_entity, derived))
            })
        },
    )
}

/// The revision keys and export seal IDs of one subject, erased ones
/// included.
#[derive(Debug, Default, Eq, PartialEq)]
struct SubjectContentV1 {
    keys: Vec<GatewayRevisionKeyV1>,
    seals: Vec<[u8; 16]>,
}

/// The revision keys and seal IDs of `actor`; both empty when the store
/// reports either set invalid or over the 4,096 bound.
///
/// # Errors
/// [`ErasureHostErrorV1::AdapterFailure`] when the store cannot be read.
fn subject_content(
    store: &dyn ErasureHostStore,
    actor: EntityId,
) -> Result<SubjectContentV1, ErasureHostErrorV1> {
    usable(
        store.gateway_revisions_of_subject(actor, GATEWAY_REVISION_ERASURE_MAX_V1),
        GATEWAY_REVISION_ERASURE_MAX_V1,
        &GatewayRevisionErrorV1::InvalidRecord,
    )
    .and_then(|keys| {
        usable(
            store.export_seals_of_subject(actor, EXPORT_SEALS_PER_SUBJECT_MAX_V1),
            EXPORT_SEALS_PER_SUBJECT_MAX_V1,
            &ExportSealErrorV1::InvalidRecord,
        )
        .map(|seals| {
            keys.zip(seals)
                .map_or_else(SubjectContentV1::default, |(keys, seals)| {
                    SubjectContentV1 { keys, seals }
                })
        })
    })
}

/// The entries of a store answer when they are at most `maximum`; `None` for
/// an over-bound answer or one the store refuses as `invalid`.
///
/// # Errors
/// [`ErasureHostErrorV1::AdapterFailure`] for any other store error.
fn usable<T, E: PartialEq>(
    answer: Result<Vec<T>, E>,
    maximum: usize,
    invalid: &E,
) -> Result<Option<Vec<T>>, ErasureHostErrorV1> {
    answer
        .map(|entries| (entries.len() <= maximum).then_some(entries))
        .or_else(|error| {
            (error == *invalid)
                .then_some(None)
                .ok_or(ErasureHostErrorV1::AdapterFailure)
        })
}

/// The digest of a set that is not empty.
fn set_digest<T>(
    set: &[T],
    digest: fn(&[T]) -> Result<ErasureReferenceV1, ErasureErrorV1>,
) -> Result<Option<ErasureReferenceV1>, ErasureErrorV1> {
    (!set.is_empty()).then(|| digest(set)).transpose()
}

/// The ELGR2 effect of `request` over `content` of `subject`.
fn revision_record(
    request: ErasureReferenceV1,
    subject: ErasureReferenceV1,
    content: &SubjectContentV1,
) -> Result<LocalOwnerEffectV1, ErasureErrorV1> {
    set_digest(&content.keys, local_erasure_gateway_revision_keys_v1).and_then(|keys_digest| {
        set_digest(&content.seals, local_erasure_export_seals_v1).and_then(|seals_digest| {
            LocalErasureGatewayRevisionsV1 {
                request,
                subject,
                key_count: content.keys.len() as u64,
                keys_digest,
                seal_count: content.seals.len() as u64,
                seals_digest,
            }
            .to_canonical_cbor()
            .map(LocalOwnerEffectV1::GatewayRevisionErasure)
        })
    })
}

/// What the signer and the dispatch order re-derive a `gateway-revision`
/// command's owner result from: the ELGR2 its subject's keys and seals yield,
/// and the actor with those keys and seals.
type RevisionEvidenceV1 = (LocalOwnerEffectV1, (EntityId, SubjectContentV1));

/// The revision evidence of `command`, `None` for a command that does not
/// target its request's subject revisions or whose sets are unusable or both
/// empty.
///
/// # Errors
/// As [`revision_subject`] and [`subject_content`].
fn revision_evidence(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
) -> Result<Option<RevisionEvidenceV1>, ErasureHostErrorV1> {
    revision_subject(store, command).and_then(|found| {
        found.map_or(Ok(None), |(actor, subject)| {
            subject_content(store, actor).map(|content| {
                revision_record(command.request, subject, &content)
                    .ok()
                    .map(|effect| (effect, (actor, content)))
            })
        })
    })
}

/// The `gateway-revision` owner result of `command`: every revision and seal
/// of the request's subject erased in one transaction, then the ELGR2 of both
/// sets with the positive ELO1.
fn erased_revisions(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
) -> Result<ErasureOwnerResultV1, ErasureHostErrorV1> {
    revision_subject(store, command)
        .and_then(|found| found.ok_or(ErasureHostErrorV1::Conflict))
        .and_then(|(actor, subject)| {
            subject_content(store, actor)
                .and_then(|content| erase_content(store, &content).map(|erased| (content, erased)))
                .and_then(|(content, erased)| {
                    if erased {
                        revision_record(command.request, subject, &content)
                            .map_err(map_erasure_error)
                            .and_then(|effect| committed(store, command, None, effect))
                    } else {
                        negative(store, command, ErasureErrorV1::ArtifactDeletionFailed)
                    }
                })
        })
}

/// Erase `content` in one transaction; whether every revision and seal is
/// erased.
///
/// # Errors
/// [`ErasureHostErrorV1::AdapterFailure`] when the store cannot erase.
fn erase_content(
    store: &mut dyn ErasureHostStore,
    content: &SubjectContentV1,
) -> Result<bool, ErasureHostErrorV1> {
    let revisions = GatewayRevisionErasureHostV1::new();
    let seals = ExportSealErasureHostV1::new();
    erased_all(
        store.erase_subject_content(
            content
                .keys
                .iter()
                .map(|key| revisions.authorize_erasure(*key))
                .collect(),
            content
                .seals
                .iter()
                .map(|seal_id| seals.authorize_erasure(*seal_id))
                .collect(),
        ),
    )
}

/// Whether a store answer to an erasure names a tombstone for every revision
/// and a held row for every seal, and at least one of either. A set the store
/// refuses as invalid is not erased.
///
/// # Errors
/// [`ErasureHostErrorV1::AdapterFailure`] for any other store error.
fn erased_all(
    answer: Result<ErasedSubjectContentV1, ExportSealErrorV1>,
) -> Result<bool, ErasureHostErrorV1> {
    match answer {
        Ok(erased) => Ok(names_everything(&erased)),
        Err(ExportSealErrorV1::InvalidRecord) => Ok(false),
        Err(_) => Err(ErasureHostErrorV1::AdapterFailure),
    }
}

/// Whether `erased` names at least one revision or seal and held each one.
fn names_everything(erased: &ErasedSubjectContentV1) -> bool {
    !(erased.revisions.is_empty() && erased.seals.is_empty())
        && erased.revisions.iter().all(Option::is_some)
        && erased.seals.iter().all(|held| *held)
}

/// Whether every revision key and seal of `evidence` is erased in the store.
///
/// # Errors
/// [`ErasureHostErrorV1::AdapterFailure`] when one cannot be read.
fn revisions_erased(
    store: &dyn ErasureHostStore,
    evidence: &RevisionEvidenceV1,
) -> Result<bool, ErasureHostErrorV1> {
    let (actor, content) = &evidence.1;
    let revisions = content.keys.iter().map(|key| {
        store
            .load_gateway_revision(*key)
            .map(|state| matches!(state, Some(GatewayRevisionStateV1::Erased(_))))
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)
    });
    let seals = content.seals.iter().map(|seal_id| {
        store
            .load_export_seal_of(*seal_id, *actor)
            .map(|state| state == Some(ExportSealStateV1::Erased))
            .map_err(|_| ErasureHostErrorV1::AdapterFailure)
    });
    revisions
        .chain(seals)
        .try_fold(true, |all, erased| erased.map(|erased| all && erased))
}

/// The cache signal runs after the `gateway-revision` owner: every
/// `gateway-revision` obligation of `active` has a retained ELO1.
///
/// # Errors
/// [`ErasureHostErrorV1::Conflict`] while one has none; otherwise the
/// payload-free read error.
fn revisions_executed(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    active: &ErasureRetryAdmissionV1,
) -> Result<(), ErasureHostErrorV1> {
    revision_owner(store).and_then(|owner| {
        other_commands(store, command, active).and_then(|others| {
            others
                .iter()
                .filter(|other| Some(other.destruction.owner) == owner)
                .try_for_each(|other| {
                    revision_evidence(store, other).and_then(|evidence| {
                        retained_candidate(store, other, evidence)
                            .then_some(())
                            .ok_or(ErasureHostErrorV1::Conflict)
                    })
                })
        })
    })
}

/// Whether the store retains the ELO1 of the `gateway-revision` command
/// `command`: positive over its ELGR2 `evidence`, or the permanent negative.
fn retained_candidate(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    evidence: Option<RevisionEvidenceV1>,
) -> bool {
    evidence
        .map(|(effect, _)| (None, Ok(effect)))
        .into_iter()
        .chain([(
            Some(ErasureErrorV1::ArtifactDeletionFailed),
            negative_effect(command, ErasureErrorV1::ArtifactDeletionFailed),
        )])
        .any(|(error, effect)| {
            effect
                .and_then(|effect| {
                    PreparedLocalOwnerEffectV1::new(effect, owner_binding(command, error))
                })
                .and_then(|prepared| retained(store, prepared.owner_result().reference()))
                == Ok(true)
        })
}

/// The `client-cache-signal` effect of `command`: the ELCG1 of the
/// request's committed ERSC1 at the attempt's admitted position.
fn cache_effect(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    active: &ErasureRetryAdmissionV1,
) -> Result<LocalOwnerEffectV1, ErasureHostErrorV1> {
    committed_scope(store, command.request).and_then(|(commitment, _)| {
        cache_record(command, commitment.reference(), active.admitted_position())
            .map_err(map_erasure_error)
    })
}

/// Every effect the Local executor can commit for `command`, with its
/// outcome: its class's positive record, an existing tombstone of its key,
/// the recorded ELXW1 of its withdrawn `ELXR1` target among `withdrawn`,
/// the ELGR2 its subject's `revisions` yield, and each negative code. A command of another class simply has no ELO1
/// over the other classes' candidates.
fn candidate_effects(
    command: &ErasureOwnerCommandV1,
    (scope, generation): (ErasureReferenceV1, u64),
    registry: Option<&KeyRegistryStateV1>,
    withdrawn: &[RecordedWithdrawalV1],
    revisions: Option<&LocalOwnerEffectV1>,
) -> Vec<CandidateEffectV1> {
    let tombstone = key_identity(registry, command.destruction.target.key_digest)
        .and_then(|identity| registry.and_then(|registry| registry.tombstone(identity)));
    let mut candidates = vec![
        (None, cache_record(command, scope, generation)),
        (None, disposition_record(command)),
        (None, timeline_payload::payload_record(command)),
        (None, purge_record(command)),
    ];
    candidates.extend(
        NEGATIVE_CODES
            .iter()
            .map(|code| (Some(*code), negative_effect(command, *code))),
    );
    candidates.extend(tombstone.map(|tombstone| {
        (
            None,
            Ok(LocalOwnerEffectV1::ExistingTombstone(Box::new(tombstone))),
        )
    }));
    candidates.extend(revisions.map(|effect| (None, Ok(effect.clone()))));
    candidates.extend(
        withdrawn
            .iter()
            .filter(|recorded| recorded.target == command.destruction.target.artifact_digest)
            .map(|recorded| {
                (
                    None,
                    Ok(LocalOwnerEffectV1::RecipientExportWithdrawal(
                        recorded.elxw1.clone(),
                    )),
                )
            }),
    );
    candidates
}

/// Whether the store retains an ELO1 of `command`: the owner result of any
/// outcome the Local executor can commit for it.
fn has_owner_result(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    scope: (ErasureReferenceV1, u64),
    registry: Option<&KeyRegistryStateV1>,
    withdrawn: &[RecordedWithdrawalV1],
    revisions: Option<&LocalOwnerEffectV1>,
) -> Result<bool, ErasureHostErrorV1> {
    candidate_effects(command, scope, registry, withdrawn, revisions)
        .into_iter()
        .map(|(error, effect)| {
            effect
                .and_then(|effect| {
                    PreparedLocalOwnerEffectV1::new(effect, owner_binding(command, error))
                })
                .and_then(|prepared| retained(store, prepared.owner_result().reference()))
        })
        .find(|probe| *probe != Ok(false))
        .unwrap_or(Ok(false))
        .map_err(map_erasure_error)
}

/// Whether the store retains the object at `reference`.
///
/// # Errors
/// The store's read error, other than the absence of the object.
fn retained(
    store: &dyn ErasureHostStore,
    reference: ErasureReferenceV1,
) -> Result<bool, ErasureErrorV1> {
    match store.read_object(reference) {
        Ok(_) => Ok(true),
        Err(ErasureErrorV1::ProvenanceMissing) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The command of every obligation of `active` other than `command`'s,
/// rebuilt from its retained obligation.
fn other_commands(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    active: &ErasureRetryAdmissionV1,
) -> Result<Vec<ErasureOwnerCommandV1>, ErasureHostErrorV1> {
    let attempt = active.reference();
    active
        .unresolved_obligations()
        .iter()
        .filter(|obligation| **obligation != command.destruction.obligation)
        .map(|obligation| {
            store
                .read_object(*obligation)
                .and_then(|bytes| ErasureObligationV1::from_canonical_cbor(&bytes))
                .map(|obligation| ErasureOwnerCommandV1 {
                    request: command.request,
                    destruction: ErasureDestructionCommandV1::from_obligation(&obligation, attempt),
                })
                .map_err(map_erasure_error)
        })
        .collect()
}

/// Whether every obligation of `active` other than `command`'s has a
/// retained ELO1 of this attempt, so the local replica runs after every
/// other owner of the request (F1). The recorded ELXW1 of every withdrawn
/// export target among them is read from one snapshot (ADR-138 §5).
///
/// # Errors
/// [`ErasureHostErrorV1::Conflict`] while another owner has no owner
/// result; otherwise the payload-free read error.
fn others_executed(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    active: &ErasureRetryAdmissionV1,
    limits: ErasureRecoveryLimitsV1,
) -> Result<(), ErasureHostErrorV1> {
    committed_scope(store, command.request)
        .and_then(|(commitment, _)| loaded_registry(store).map(|registry| (commitment, registry)))
        .and_then(|(commitment, registry)| {
            other_commands(store, command, active).and_then(|remaining| {
                let targets = remaining
                    .iter()
                    .filter(|other| {
                        other.destruction.target.artifact_class == ErasureArtifactClassV1::Export
                    })
                    .map(|other| other.destruction.target.artifact_digest)
                    .collect::<Vec<_>>();
                recorded_withdrawals(store, limits, &targets).and_then(|withdrawn| {
                    let scope = (commitment.reference(), active.admitted_position());
                    remaining
                        .iter()
                        .map(|other| {
                            revision_evidence(store, other).and_then(|revisions| {
                                has_owner_result(
                                    store,
                                    other,
                                    scope,
                                    registry.as_ref(),
                                    &withdrawn,
                                    revisions.as_ref().map(|(effect, _)| effect),
                                )
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()
                })
            })
        })
        .and_then(|executed| {
            executed
                .into_iter()
                .all(std::convert::identity)
                .then_some(())
                .ok_or(ErasureHostErrorV1::Conflict)
        })
}

/// The `local-replica` owner result of `command`.
///
/// The purge runs here, outside every store fence and transaction, because
/// `VACUUM` cannot run inside one. ELRP1 and its ELO1 commit straight after
/// a positive purge, so the purge and its record are not atomic: a crash
/// between them re-runs the idempotent purge. `ReplicaTimeout` is the one
/// transient negative; every other purge failure is the permanent
/// `ReplicaNegativeAcknowledgement`.
fn purged_replica(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
) -> Result<ErasureOwnerResultV1, ErasureHostErrorV1> {
    match store.purge_local_replica_residue() {
        Ok(()) => purge_record(command)
            .map_err(map_erasure_error)
            .and_then(|effect| committed(store, command, None, effect)),
        Err(ErasureErrorV1::ReplicaTimeout) => {
            negative(store, command, ErasureErrorV1::ReplicaTimeout)
        }
        Err(_) => negative(
            store,
            command,
            ErasureErrorV1::ReplicaNegativeAcknowledgement,
        ),
    }
}

/// The command the retained ELO1 `owner_result` answers, rebuilt from its
/// retained obligation and the attempt the ELO1 names.
///
/// # Errors
/// [`ErasureHostErrorV1::AuthorizationDenied`] when the ELO1 or its
/// obligation cannot be read.
fn bound_command(
    store: &dyn ErasureHostStore,
    owner_result: ErasureReferenceV1,
) -> Result<ErasureOwnerCommandV1, ErasureHostErrorV1> {
    ErasurePersistencePortV1::read_object(store, owner_result)
        .and_then(|bytes| LocalErasureOwnerResultV1::from_canonical_cbor(&bytes))
        .and_then(|elo1| {
            store
                .read_object(elo1.obligation)
                .and_then(|bytes| ErasureObligationV1::from_canonical_cbor(&bytes))
                .map(|obligation| ErasureOwnerCommandV1 {
                    request: elo1.request,
                    destruction: ErasureDestructionCommandV1::from_obligation(
                        &obligation,
                        elo1.attempt,
                    ),
                })
        })
        .ok()
        .ok_or(ErasureHostErrorV1::AuthorizationDenied)
}

/// Whether the Local executor's path for `work` can commit `effect` with
/// outcome `error`: its class's own positive record, or one of the
/// negative codes that path emits. A tombstone a
/// key destruction commits is matched as the tombstone the registry holds,
/// and a withdrawal's ELXW1 as the disposition its row records.
fn emits(work: OwnerWorkV1, error: Option<ErasureErrorV1>, effect: &LocalOwnerEffectV1) -> bool {
    error.map_or_else(
        || emits_positive(work, effect),
        |code| matches!(effect, LocalOwnerEffectV1::Negative(_)) && emits_negative(work, code),
    )
}

/// Whether the path for `work` commits `effect` as its positive record.
fn emits_positive(work: OwnerWorkV1, effect: &LocalOwnerEffectV1) -> bool {
    positive_work(effect) == Some(work)
}

/// The work whose path commits `effect` as its positive record, none for an
/// effect that is no positive record.
fn positive_work(effect: &LocalOwnerEffectV1) -> Option<OwnerWorkV1> {
    match effect {
        LocalOwnerEffectV1::ArtifactDisposition(record) => {
            [OwnerWorkV1::Disposition, OwnerWorkV1::TimelinePayload]
                .into_iter()
                .find(|work| disposes(*work, record))
        }
        LocalOwnerEffectV1::CacheGeneration(_) => Some(OwnerWorkV1::CacheGeneration),
        LocalOwnerEffectV1::ExistingTombstone(_) => Some(OwnerWorkV1::KeyDestruction),
        LocalOwnerEffectV1::ReplicaPurge(_) => Some(OwnerWorkV1::ReplicaPurge),
        LocalOwnerEffectV1::RecipientExportWithdrawal(_) => {
            Some(OwnerWorkV1::RecipientExportWithdrawal)
        }
        LocalOwnerEffectV1::GatewayRevisionErasure(_) => Some(OwnerWorkV1::GatewayRevisionErasure),
        _ => None,
    }
}

/// Whether the ELAD1 `record` is the one the path for `work` commits: a
/// disposition redacts its artifact, a `timeline-payload` check finds the
/// content destroyed.
fn disposes(work: OwnerWorkV1, record: &[u8]) -> bool {
    LocalErasureArtifactDispositionV1::from_canonical_cbor(record).is_ok_and(|record| {
        matches!(
            (work, record.redaction),
            (OwnerWorkV1::Disposition, LocalErasureRedactionV1::Redacted)
                | (
                    OwnerWorkV1::TimelinePayload,
                    LocalErasureRedactionV1::Destroyed
                )
        )
    })
}

/// Whether the path for `work` emits the negative `code`.
fn emits_negative(work: OwnerWorkV1, code: ErasureErrorV1) -> bool {
    match work {
        OwnerWorkV1::Refused(refused) => code == refused,
        other => negative_codes(other).contains(&code),
    }
}

/// The negative codes of the path for `work`, other than a refused class's
/// own code.
const fn negative_codes(work: OwnerWorkV1) -> &'static [ErasureErrorV1] {
    match work {
        OwnerWorkV1::Disposition
        | OwnerWorkV1::RecipientExportWithdrawal
        | OwnerWorkV1::GatewayRevisionErasure
        | OwnerWorkV1::TimelinePayload => &[ErasureErrorV1::ArtifactDeletionFailed],
        OwnerWorkV1::KeyDestruction => &[ErasureErrorV1::KeyDestructionFailed],
        OwnerWorkV1::ReplicaPurge => &[
            ErasureErrorV1::ReplicaTimeout,
            ErasureErrorV1::ReplicaNegativeAcknowledgement,
        ],
        OwnerWorkV1::CacheGeneration | OwnerWorkV1::Refused(_) => &[],
    }
}

/// What the signer re-derives one command's owner result from, read once:
/// the committed ERSC1 and the attempt's admitted position, the key
/// registry, the request's effective scope Timelines, and the withdrawn row
/// of the command's `ELXR1` target with its recorded ELXW1, from one
/// snapshot taken with that target (ADR-138 §7).
struct OwnerEvidenceV1 {
    scope: (ErasureReferenceV1, u64),
    registry: Option<KeyRegistryStateV1>,
    timelines: Vec<TimelineId>,
    withdrawn: Vec<RecordedWithdrawalV1>,
    revisions: Option<RevisionEvidenceV1>,
}

/// The evidence the signer re-derives `command`'s owner result from.
///
/// # Errors
/// The payload-free error of an unreadable scope, registry or snapshot.
fn owner_evidence(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    active: &ErasureRetryAdmissionV1,
    limits: ErasureRecoveryLimitsV1,
) -> Result<OwnerEvidenceV1, ErasureHostErrorV1> {
    committed_scope(store, command.request).and_then(|(commitment, extensions)| {
        loaded_registry(store).and_then(|registry| {
            recorded_withdrawals(store, limits, &[command.destruction.target.artifact_digest])
                .and_then(|withdrawn| {
                    revision_evidence(store, command).map(|revisions| OwnerEvidenceV1 {
                        scope: (commitment.reference(), active.admitted_position()),
                        registry,
                        timelines: effective_timelines(&commitment, &extensions),
                        withdrawn,
                        revisions,
                    })
                })
        })
    })
}

/// The outcome of the committed effect of `command` whose ELO1 is
/// `owner_result`, among the effects the path for `work` can commit.
///
/// # Errors
/// [`ErasureHostErrorV1::AuthorizationDenied`] when no committed effect of
/// that path yields `owner_result`.
fn committed_outcome(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    owner_result: ErasureReferenceV1,
    work: OwnerWorkV1,
    evidence: &OwnerEvidenceV1,
) -> Result<Option<ErasureErrorV1>, ErasureHostErrorV1> {
    candidate_effects(
        command,
        evidence.scope,
        evidence.registry.as_ref(),
        &evidence.withdrawn,
        evidence.revisions.as_ref().map(|(effect, _)| effect),
    )
    .into_iter()
    .filter(|(error, effect)| {
        effect
            .as_ref()
            .is_ok_and(|effect| emits(work, *error, effect))
    })
    .filter_map(|(error, effect)| {
        effect
            .and_then(|effect| {
                PreparedLocalOwnerEffectV1::new(effect, owner_binding(command, error))
            })
            .ok()
            .map(|prepared| (error, prepared))
    })
    .find(|(_, prepared)| prepared.owner_result().reference() == owner_result)
    .filter(|(_, prepared)| {
        prepared.effect_object().is_none_or(|effect| {
            store
                .read_object(effect.reference())
                .is_ok_and(|bytes| bytes == effect.canonical_cbor())
        })
    })
    .map(|(error, _)| error)
    .ok_or(ErasureHostErrorV1::AuthorizationDenied)
}

/// The rules a positive outcome must still meet when it is signed: a
/// redacted ELAD1 (`redactable`), every key the ARD1 row depends on
/// tombstoned, as when the executor emitted it; a destroyed ELAD1 of a
/// `timeline-payload` check, every person key of the subject tombstoned; a
/// positive ELXW1 the withdrawal rules (`withdrawal_bound`) against its row.
///
/// # Errors
/// [`ErasureHostErrorV1::AuthorizationDenied`] when a rule fails;
/// otherwise the payload-free read error.
fn positive_rules(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    owner_result: ErasureReferenceV1,
    outcome: (OwnerWorkV1, Option<ErasureErrorV1>),
    evidence: &OwnerEvidenceV1,
) -> Result<(), ErasureHostErrorV1> {
    match outcome {
        (OwnerWorkV1::Disposition, None) => redactable(store, command),
        (OwnerWorkV1::RecipientExportWithdrawal, None) => {
            Ok(evidence.withdrawn.iter().any(|recorded| {
                withdrawal_bound(recorded, command, owner_result, &evidence.timelines)
            }))
        }
        other => host_record_rule(store, command, other, evidence),
    }
    .and_then(|holds| {
        holds
            .then_some(())
            .ok_or(ErasureHostErrorV1::AuthorizationDenied)
    })
}

/// The rule a positive outcome about host records must still meet when it is
/// signed: for `gateway-revision`, every revision and seal of the subject is
/// erased; for a `timeline-payload` check, every person key of the subject is
/// tombstoned. Every other outcome has no further rule.
///
/// # Errors
/// The payload-free read error of a record that cannot be read.
fn host_record_rule(
    store: &dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    outcome: (OwnerWorkV1, Option<ErasureErrorV1>),
    evidence: &OwnerEvidenceV1,
) -> Result<bool, ErasureHostErrorV1> {
    match outcome {
        (OwnerWorkV1::GatewayRevisionErasure, None) => evidence
            .revisions
            .as_ref()
            .map_or(Ok(false), |revisions| revisions_erased(store, revisions)),
        (OwnerWorkV1::TimelinePayload, None) => {
            timeline_payload::request_person(store, command.request)
                .map(|person| person_keys_destroyed(evidence.registry.as_ref(), person))
        }
        _ => Ok(true),
    }
}

/// Whether `owner_result` is the ELO1 of a committed outcome the Local
/// executor's path for the dispatched `command`'s class can produce, and a
/// positive one still meets its class's rules (`positive_rules`).
///
/// # Errors
/// [`ErasureHostErrorV1::Conflict`] unless the active attempt dispatches
/// `command`; [`ErasureHostErrorV1::AuthorizationDenied`] when no committed
/// effect of `command` yields `owner_result`, or a rule fails; otherwise the
/// payload-free read error.
fn committed_owner_result(
    store: &mut dyn ErasureHostStore,
    command: &ErasureOwnerCommandV1,
    owner_result: ErasureReferenceV1,
    limits: ErasureRecoveryLimitsV1,
) -> Result<(), ErasureHostErrorV1> {
    owner_work(store, command)
        .and_then(|(work, active)| {
            owner_evidence(store, command, &active, limits).map(|evidence| (work, evidence))
        })
        .and_then(|(work, evidence)| {
            committed_outcome(store, command, owner_result, work, &evidence).and_then(|error| {
                positive_rules(store, command, owner_result, (work, error), &evidence)
            })
        })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use pos_core::{GatewayRevisionKindV1, GatewayRevisionTombstoneV1};
    use std::num::NonZeroU64;

    fn key(revision: u64) -> Result<GatewayRevisionKeyV1, &'static str> {
        NonZeroU64::new(revision)
            .map(|revision| {
                GatewayRevisionKeyV1::new(GatewayRevisionKindV1::Preference, [7; 16], revision)
            })
            .ok_or("zero revision")
    }

    #[test]
    fn a_store_answer_is_usable_up_to_the_bound_and_not_when_refused() {
        let invalid = GatewayRevisionErrorV1::InvalidRecord;
        let answer =
            |entries: Result<Vec<u8>, GatewayRevisionErrorV1>| usable(entries, 2, &invalid);
        assert_eq!(answer(Ok(Vec::new())), Ok(Some(Vec::new())));
        assert_eq!(answer(Ok(vec![1, 2])), Ok(Some(vec![1, 2])));
        assert_eq!(answer(Ok(vec![1, 2, 3])), Ok(None));
        assert_eq!(answer(Err(invalid)), Ok(None));
        assert_eq!(
            answer(Err(GatewayRevisionErrorV1::Unavailable)),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
    }

    #[test]
    fn an_erasure_answer_is_erased_only_with_every_revision_and_seal() -> Result<(), &'static str> {
        let tombstone = |revision| {
            key(revision).map(|key| {
                GatewayRevisionTombstoneV1::new(
                    key,
                    EntityId::from_ulid(ulid::Ulid::from_bytes([3; 16])),
                    [5; 32],
                )
            })
        };
        let answer = |revisions, seals| erased_all(Ok(ErasedSubjectContentV1 { revisions, seals }));
        let both = vec![Some(tombstone(1)?), Some(tombstone(2)?)];
        assert_eq!(answer(Vec::new(), Vec::new()), Ok(false));
        assert_eq!(answer(vec![None], Vec::new()), Ok(false));
        assert_eq!(answer(Vec::new(), vec![false]), Ok(false));
        assert_eq!(answer(both.clone(), Vec::new()), Ok(true));
        assert_eq!(answer(Vec::new(), vec![true, true]), Ok(true));
        assert_eq!(answer(both.clone(), vec![true]), Ok(true));
        assert_eq!(answer(both, vec![true, false]), Ok(false));
        assert_eq!(
            answer(vec![Some(tombstone(1)?), None], vec![true]),
            Ok(false)
        );
        assert_eq!(erased_all(Err(ExportSealErrorV1::InvalidRecord)), Ok(false));
        assert_eq!(
            erased_all(Err(ExportSealErrorV1::Unavailable)),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        Ok(())
    }

    #[test]
    fn every_work_commits_only_its_own_positive_and_negative_effects() {
        let negative = LocalOwnerEffectV1::Negative(vec![0]);
        let revisions = LocalOwnerEffectV1::GatewayRevisionErasure(vec![0]);
        let works = [
            OwnerWorkV1::Disposition,
            OwnerWorkV1::CacheGeneration,
            OwnerWorkV1::Refused(ErasureErrorV1::BackupInventoryIncomplete),
            OwnerWorkV1::KeyDestruction,
            OwnerWorkV1::ReplicaPurge,
            OwnerWorkV1::RecipientExportWithdrawal,
            OwnerWorkV1::GatewayRevisionErasure,
            OwnerWorkV1::TimelinePayload,
        ];
        for work in works {
            let positive = work == OwnerWorkV1::GatewayRevisionErasure;
            assert_eq!(emits(work, None, &revisions), positive);
            assert_eq!(
                emits(
                    work,
                    Some(ErasureErrorV1::ArtifactDeletionFailed),
                    &negative
                ),
                positive
                    || matches!(
                        work,
                        OwnerWorkV1::Disposition
                            | OwnerWorkV1::RecipientExportWithdrawal
                            | OwnerWorkV1::TimelinePayload
                    )
            );
            assert!(!emits(
                work,
                Some(ErasureErrorV1::ArtifactDeletionFailed),
                &revisions
            ));
        }
        assert!(emits(
            OwnerWorkV1::Refused(ErasureErrorV1::BackupInventoryIncomplete),
            Some(ErasureErrorV1::BackupInventoryIncomplete),
            &negative
        ));
        assert!(!emits(
            OwnerWorkV1::CacheGeneration,
            Some(ErasureErrorV1::ReplicaTimeout),
            &negative
        ));
        assert!(emits(
            OwnerWorkV1::ReplicaPurge,
            Some(ErasureErrorV1::ReplicaTimeout),
            &negative
        ));
        assert!(emits(
            OwnerWorkV1::KeyDestruction,
            Some(ErasureErrorV1::KeyDestructionFailed),
            &negative
        ));
    }

    #[test]
    fn a_negative_result_is_no_work_s_positive_record() {
        let negative = LocalOwnerEffectV1::Negative(vec![0]);
        for work in [
            OwnerWorkV1::Disposition,
            OwnerWorkV1::TimelinePayload,
            OwnerWorkV1::Refused(ErasureErrorV1::BackupInventoryIncomplete),
        ] {
            assert!(!emits(work, None, &negative));
        }
    }

    #[test]
    fn an_artifact_record_counts_only_for_the_work_that_disposes_so() -> Result<(), ErasureErrorV1>
    {
        let record = |redaction| {
            LocalErasureArtifactDispositionV1 {
                request: ErasureReferenceV1::from_digest([1; 32]),
                artifact_class: ErasureArtifactClassV1::ForkOrSnapshot,
                artifact_digest: ErasureReferenceV1::from_digest([2; 32]),
                redaction,
                replay_claim_to: ErasureReplayClaimV1::StructuralOnly,
            }
            .to_canonical_cbor()
            .map(LocalOwnerEffectV1::ArtifactDisposition)
        };
        let redacted = record(LocalErasureRedactionV1::Redacted)?;
        let destroyed = record(LocalErasureRedactionV1::Destroyed)?;
        for (work, effect, emitted) in [
            (OwnerWorkV1::Disposition, &redacted, true),
            (OwnerWorkV1::Disposition, &destroyed, false),
            (OwnerWorkV1::TimelinePayload, &destroyed, true),
            (OwnerWorkV1::TimelinePayload, &redacted, false),
            (OwnerWorkV1::CacheGeneration, &destroyed, false),
        ] {
            assert_eq!(emits(work, None, effect), emitted);
        }
        assert!(!disposes(OwnerWorkV1::Disposition, &[0]));
        Ok(())
    }

    #[test]
    fn the_key_step_is_not_tried_while_a_run_holds_opened_data() {
        let removal = ResidentPersonKeyRemovalV1 {
            key_id: [1; 16],
            person: EntityId::from_ulid(ulid::Ulid::from_bytes([3; 16])),
            erasure: None,
        };
        let key_file = crate::erasure_host::test_person_keys::DerivedKeyFileV1;
        assert!(taken_out(&key_file, &removal, false));
        assert!(!taken_out(&key_file, &removal, true));
    }

    #[test]
    fn the_owners_of_a_category_run_revision_first_and_cache_signal_last() {
        let owner = |byte: u8| ErasureReferenceV1::from_digest([byte; 32]);
        let owners = [
            (Artifact, owner(1), OwnerWorkV1::CacheGeneration),
            (Artifact, owner(2), OwnerWorkV1::Disposition),
            (Artifact, owner(3), OwnerWorkV1::GatewayRevisionErasure),
        ];
        assert_eq!(
            [1, 2, 3, 4].map(|byte| owner_tier(&owners, owner(byte))),
            [2, 1, 0, 1]
        );
    }

    fn authorization() -> LocalErasureAuthorizationV1 {
        LocalErasureAuthorizationV1 {
            principal_ref: ErasureReferenceV1::from_digest([1; 32]),
            actor_entity: EntityId::from_ulid(ulid::Ulid::from_bytes([3; 16])),
            operation: "operation".to_owned(),
            authority_registry_digest: ErasureReferenceV1::from_digest([2; 32]),
            authority_chain: TimelineId::from_ulid(ulid::Ulid::from_bytes([4; 16])),
            chain_head_position: 1,
            revocation_epoch: 0,
            erq1_request: ErasureReferenceV1::from_digest([5; 32]),
        }
    }

    #[test]
    fn a_command_binds_a_subject_only_by_its_own_revision_target() -> Result<(), ErasureErrorV1> {
        let authorization = authorization();
        let store = ErasureReferenceV1::from_digest([6; 32]);
        let subject =
            local_erasure_subject_v1(authorization.principal_ref, authorization.actor_entity)?;
        let target = local_erasure_gateway_revisions_target_v1(store, subject)?;
        assert_eq!(
            revision_binding(&authorization, subject, store, target),
            Ok(Some((authorization.actor_entity, subject)))
        );
        // Another target, the target of another subject, the target under
        // another store identity, and a request of another subject.
        let other = ErasureReferenceV1::from_digest([7; 32]);
        for (request_subject, identity, candidate) in [
            (subject, store, other),
            (
                subject,
                store,
                local_erasure_gateway_revisions_target_v1(store, other)?,
            ),
            (
                subject,
                store,
                local_erasure_gateway_revisions_target_v1(other, subject)?,
            ),
            (other, store, target),
        ] {
            assert_eq!(
                revision_binding(&authorization, request_subject, identity, candidate),
                Ok(None)
            );
        }
        Ok(())
    }
}
