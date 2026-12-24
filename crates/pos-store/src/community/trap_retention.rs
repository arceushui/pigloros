//! Retained trap inputs: the exact invocation of a trapped member, encrypted
//! under a key of its own and indexed by a clear TRN1, so that the trap can
//! be reproduced later.
//!
//! A failure Abort stages one input per trapped member and publishes it in
//! the Abort's transaction. A member holds at most one live input, so the
//! erasure reserve its context holds always covers it, and each Timeline
//! bounds the plaintext bytes it retains. An input that is not retained never
//! refuses the Abort: the domain records why.

use std::collections::BTreeMap;

use pos_core::community_lifecycle::{
    community_catalogue_owner_v1, trap_coordinate_commitment_v1, CommunityArtifactHeaderInputV1,
    CommunityArtifactHeaderV1, CommunityArtifactKindV1, CommunityArtifactOperationV1,
    CommunityArtifactPurposeV1, CommunityKeyIntentInputV1, CommunityLifecycleErrorV1 as Error,
    CommunityMemberSlotsV1, CommunityPassKeyV1, CommunityPreparedInvocationV1,
    CommunityProfileMemberV1, CommunityRecordKindsV1, ComponentTrapClassV1, HostArchitectureV1,
    RetainedTrapInputFieldsV1, RetainedTrapInputV1, RetainedTrapPlaintextV1, TrapCoordinateInputV1,
    TrapCoordinateV1,
};
use pos_core::{
    ArtifactRegistrationCatalogRowV1, EventStore, Hash, KeyIdentityV1, KeyRegistrationV1,
    KeyRegistryStateV1, TimelineId,
};
use zeroize::Zeroizing;

use super::memory_domain::MemoryCommunityDomainV1;
use super::pass_record::CommunityPassMemberDigestsV1;
use super::protection::derive_registration;
use super::vault::{fresh_identity, fresh_material, VaultKeyV1};

/// The plaintext bytes a Timeline retains when its owner set no bound.
pub const COMMUNITY_TRAP_INPUT_DEFAULT_BOUND_BYTES_V1: u64 = 64 * 1024 * 1024;

/// The largest byte bound an owner can set.
pub const COMMUNITY_TRAP_INPUT_MAXIMUM_BOUND_BYTES_V1: u64 = 1024 * 1024 * 1024;

#[cfg(target_arch = "x86_64")]
const HOST_ARCHITECTURE: HostArchitectureV1 = HostArchitectureV1::X86_64;
#[cfg(target_arch = "aarch64")]
const HOST_ARCHITECTURE: HostArchitectureV1 = HostArchitectureV1::Aarch64;

/// Why a failure Abort retained no input for a trapped member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommunityTrapInputNotRetainedCauseV1 {
    /// The Timeline's byte bound would be passed.
    ByteBound,
    /// The drawn retention identity already names a key or an input.
    RetentionIdCollision,
    /// The member already holds a live input.
    MemberRetentionHeld,
}

/// One trapped member whose input was not retained. Its trap can never be
/// reproduced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommunityTrapInputNotRetainedV1 {
    /// The CFI1 of the trapped invocation.
    pub invocation_failure_digest: Hash,
    /// CMB1 of the trapping member.
    pub member_binding_digest: Hash,
    /// Why nothing was retained.
    pub cause: CommunityTrapInputNotRetainedCauseV1,
}

/// One live retained input.
struct LiveTrapInputV1 {
    record: RetainedTrapInputV1,
    /// The roster member holding it, the same across generations.
    stable_entry: String,
}

/// The domain's retained trap inputs.
#[derive(Default)]
pub(super) struct CommunityTrapRetentionV1 {
    byte_bounds: BTreeMap<TimelineId, u64>,
    /// Every live input by `(T, retention_id)`.
    live: BTreeMap<(TimelineId, [u8; 16]), LiveTrapInputV1>,
    /// What each failure Abort did not retain, by `(T, reservation operation
    /// ID)`.
    not_retained: BTreeMap<(TimelineId, [u8; 16]), Vec<CommunityTrapInputNotRetainedV1>>,
}

/// What the writer reads of the aborting pass.
#[derive(Clone, Copy)]
pub(super) struct TrapPassV1<'a> {
    pub(super) pass_key: CommunityPassKeyV1,
    pub(super) scope_cover_digest: Hash,
    /// The CFI1s' evidence horizon.
    pub(super) evidence_not_after_micros: u64,
    /// The failure cohort key, whose scope set and authority request every
    /// trap key carries.
    pub(super) cohort_key: [u8; 16],
    pub(super) roster: &'a [CommunityProfileMemberV1<'a>],
    /// The invocations the live call holds.
    pub(super) prepared: &'a [&'a CommunityPreparedInvocationV1<'a>],
}

/// One trapped member of the aborting pass.
#[derive(Clone, Copy)]
pub(super) struct TrappedMemberV1 {
    pub(super) invocation_failure_digest: Hash,
    pub(super) member: CommunityPassMemberDigestsV1,
    pub(super) trap_class: ComponentTrapClassV1,
}

/// One input ready to publish.
struct StagedTrapInputV1 {
    live: LiveTrapInputV1,
    row: ArtifactRegistrationCatalogRowV1,
    key: VaultKeyV1,
}

/// What one failure Abort publishes of its trapped members.
#[derive(Default)]
pub(super) struct StagedTrapInputsV1 {
    /// The key registry with every staged input's key.
    registry: KeyRegistryStateV1,
    inputs: Vec<StagedTrapInputV1>,
    pub(super) not_retained: Vec<CommunityTrapInputNotRetainedV1>,
}

impl StagedTrapInputsV1 {
    /// Nothing staged yet, over the store's `registry`.
    pub(super) fn over(registry: KeyRegistryStateV1) -> Self {
        Self {
            registry,
            ..Self::default()
        }
    }
}

/// The TRP1 of one trapped member and the commitment its TRN1 shows.
struct TrapPlaintextV1 {
    bytes: Zeroizing<Vec<u8>>,
    coordinate_commitment: Hash,
}

impl MemoryCommunityDomainV1 {
    /// Set the plaintext bytes `timeline` may retain as trap inputs. Inputs
    /// already retained stay.
    ///
    /// # Errors
    /// Returns `BoundsExceeded` above
    /// [`COMMUNITY_TRAP_INPUT_MAXIMUM_BOUND_BYTES_V1`].
    pub fn set_trap_input_byte_bound(
        &mut self,
        timeline: TimelineId,
        bytes: u64,
    ) -> Result<(), Error> {
        if bytes > COMMUNITY_TRAP_INPUT_MAXIMUM_BOUND_BYTES_V1 {
            Err(Error::BoundsExceeded)
        } else {
            self.trap_retention.byte_bounds.insert(timeline, bytes);
            Ok(())
        }
    }

    /// The TRN1 of every live retained trap input of `timeline`.
    #[must_use]
    pub fn retained_trap_inputs(&self, timeline: TimelineId) -> Vec<RetainedTrapInputV1> {
        self.trap_retention
            .live
            .iter()
            .filter(|((retaining, _), _)| *retaining == timeline)
            .map(|(_, input)| input.record)
            .collect()
    }

    /// The trapped members whose inputs the failure Abort of
    /// `reservation_operation_id` did not retain.
    #[must_use]
    pub fn trap_inputs_not_retained(
        &self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
    ) -> &[CommunityTrapInputNotRetainedV1] {
        self.trap_retention
            .not_retained
            .get(&(timeline, reservation_operation_id))
            .map_or(&[], Vec::as_slice)
    }

    /// Stage the input of every member of `trapped`, each under a fresh
    /// retention identity. With no trapped member, the key registry is not
    /// read.
    pub(super) fn stage_trap_inputs(
        &self,
        pass: TrapPassV1<'_>,
        trapped: &[TrappedMemberV1],
    ) -> Result<StagedTrapInputsV1, Error> {
        if trapped.is_empty() {
            return Ok(StagedTrapInputsV1::default());
        }
        EventStore::load_key_registry(&self.store)
            .ok()
            .ok_or(Error::StorageUnavailable)
            .and_then(|registry| {
                let mut staged = StagedTrapInputsV1::over(registry.unwrap_or_default());
                trapped
                    .iter()
                    .try_for_each(|member| {
                        fresh_identity().and_then(|retention_id| {
                            self.stage_trap_input(pass, *member, retention_id, &mut staged)
                        })
                    })
                    .map(|()| staged)
            })
    }

    /// Stage one member's input under `retention_id`, or why it is not
    /// retained.
    ///
    /// # Errors
    /// Returns `InvalidBinding` when the call holds no invocation for the
    /// member, `EvidenceUnavailable` when the failure cohort key is not held,
    /// `StorageUnavailable` when no random bytes can be drawn or the key
    /// registry refuses the registration, and the codec refusals.
    pub(super) fn stage_trap_input(
        &self,
        pass: TrapPassV1<'_>,
        trapped: TrappedMemberV1,
        retention_id: [u8; 16],
        staged: &mut StagedTrapInputsV1,
    ) -> Result<(), Error> {
        let row = pass.roster.get(trapped.member.roster_index);
        let invocation = pass
            .prepared
            .iter()
            .find(|invocation| invocation.digest() == trapped.member.cin1_digest);
        row.zip(invocation)
            .ok_or(Error::InvalidBinding)
            .and_then(|(row, invocation)| {
                if self.member_holds_trap_input(pass.pass_key.timeline(), row.stable_entry()) {
                    return Ok(Some(
                        CommunityTrapInputNotRetainedCauseV1::MemberRetentionHeld,
                    ));
                }
                trap_plaintext(trapped, row, invocation).and_then(|plaintext| {
                    self.seal_trap_input(
                        pass,
                        trapped,
                        retention_id,
                        (row.stable_entry(), &plaintext),
                        staged,
                    )
                })
            })
            .map(|cause| {
                staged
                    .not_retained
                    .extend(cause.map(|cause| CommunityTrapInputNotRetainedV1 {
                        invocation_failure_digest: trapped.invocation_failure_digest,
                        member_binding_digest: trapped.member.cmb1_digest,
                        cause,
                    }));
            })
    }

    /// Whether the roster member `stable_entry` holds a live input on
    /// `timeline`.
    fn member_holds_trap_input(&self, timeline: TimelineId, stable_entry: &str) -> bool {
        self.trap_retention
            .live
            .iter()
            .any(|((retaining, _), input)| {
                *retaining == timeline && input.stable_entry == stable_entry
            })
    }

    /// Whether `bytes` more plaintext, after the live and staged inputs,
    /// passes `timeline`'s byte bound.
    fn passes_trap_bound(
        &self,
        timeline: TimelineId,
        staged: &StagedTrapInputsV1,
        bytes: u64,
    ) -> bool {
        let live = self
            .trap_retention
            .live
            .iter()
            .filter(|((retaining, _), _)| *retaining == timeline)
            .map(|(_, input)| input);
        let retained: u64 = live
            .chain(staged.inputs.iter().map(|input| &input.live))
            .map(|input| input.record.as_input().plaintext_length)
            .sum();
        let bound = self
            .trap_retention
            .byte_bounds
            .get(&timeline)
            .copied()
            .unwrap_or(COMMUNITY_TRAP_INPUT_DEFAULT_BOUND_BYTES_V1);
        retained + bytes > bound
    }

    /// Seal `plaintext` under a new key named by `retention_id` and stage it,
    /// unless the byte bound or a taken identity refuses it.
    fn seal_trap_input(
        &self,
        pass: TrapPassV1<'_>,
        trapped: TrappedMemberV1,
        retention_id: [u8; 16],
        (stable_entry, plaintext): (&str, &TrapPlaintextV1),
        staged: &mut StagedTrapInputsV1,
    ) -> Result<Option<CommunityTrapInputNotRetainedCauseV1>, Error> {
        let timeline = pass.pass_key.timeline();
        if self.passes_trap_bound(timeline, staged, plaintext.bytes.len() as u64) {
            return Ok(Some(CommunityTrapInputNotRetainedCauseV1::ByteBound));
        }
        trap_header(pass, retention_id).and_then(|header| {
            let identity = header.key_identity();
            let taken = staged.registry.key_record(identity).is_some()
                || self.keys.contains_key(&retention_id)
                || self
                    .trap_retention
                    .live
                    .contains_key(&(timeline, retention_id));
            if taken {
                return Ok(Some(
                    CommunityTrapInputNotRetainedCauseV1::RetentionIdCollision,
                ));
            }
            self.trap_key(pass, trapped, retention_id)
                .and_then(|mut key| {
                    staged
                        .registry
                        .register_key(KeyRegistrationV1::new(
                            identity,
                            key.intent().as_input().material_fingerprint,
                            None,
                        ))
                        .ok()
                        .ok_or(Error::StorageUnavailable)
                        .and_then(|_| key.seal_envelope(header, &plaintext.bytes))
                        .and_then(|envelope| {
                            key.close();
                            trap_row(&key, &envelope, identity)
                        })
                        .and_then(|row| {
                            trap_record(pass, trapped, retention_id, plaintext, &row)
                                .map(|record| (row, record))
                        })
                        .map(|(row, record)| {
                            staged.inputs.push(StagedTrapInputV1 {
                                live: LiveTrapInputV1 {
                                    record,
                                    stable_entry: stable_entry.to_owned(),
                                },
                                row,
                                key,
                            });
                            None
                        })
                })
        })
    }

    /// Fresh key material named by `retention_id`, for one envelope of the
    /// trapped member.
    fn trap_key(
        &self,
        pass: TrapPassV1<'_>,
        trapped: TrappedMemberV1,
        retention_id: [u8; 16],
    ) -> Result<VaultKeyV1, Error> {
        let cohort = self
            .keys
            .get(&pass.cohort_key)
            .map(|key| *key.intent().as_input())
            .ok_or(Error::EvidenceUnavailable);
        let slots = u16::try_from(trapped.member.roster_index)
            .ok()
            .ok_or(Error::InvalidBinding)
            .and_then(|slot| CommunityMemberSlotsV1::new(&[slot]));
        cohort.and_then(|cohort| {
            slots.and_then(|member_slots| {
                VaultKeyV1::provision(CommunityKeyIntentInputV1 {
                    protection_operation_id: retention_id,
                    parent_operation: CommunityArtifactOperationV1::Pass(pass.pass_key),
                    timeline: pass.pass_key.timeline(),
                    generation: pass.pass_key.generation(),
                    purpose: CommunityArtifactPurposeV1::ExecutionState,
                    scope_set_digest: cohort.scope_set_digest,
                    evidence_not_after_micros: pass.evidence_not_after_micros,
                    allowed_record_kinds: CommunityRecordKindsV1::empty()
                        .with(CommunityArtifactKindV1::RetainedTrapInput),
                    member_slots,
                    material_fingerprint: Hash::zero(),
                    authority_request_digest: cohort.authority_request_digest,
                })
            })
        })
    }

    /// Save the registrations of the staged keys, before the Abort's records
    /// commit: a registration whose envelope never committed names no
    /// material.
    pub(super) fn register_trap_keys(&mut self, staged: &StagedTrapInputsV1) -> Result<(), Error> {
        if staged.inputs.is_empty() {
            Ok(())
        } else {
            EventStore::save_key_registry(&mut self.store, &staged.registry)
                .ok()
                .ok_or(Error::StorageUnavailable)
        }
    }

    /// Publish the staged inputs of the Abort `abort`: their envelopes, keys
    /// and TRN1s, the reserve they spend and what was not retained.
    pub(super) fn publish_trap_inputs(
        &mut self,
        abort: (TimelineId, [u8; 16]),
        staged: StagedTrapInputsV1,
    ) {
        let timeline = abort.0;
        self.count_trap_inputs(timeline, staged.inputs.len() as u64);
        let mut rows = Vec::with_capacity(staged.inputs.len());
        for input in staged.inputs {
            let retention_id = input.live.record.as_input().retention_id;
            rows.push(input.row);
            self.keys.insert(retention_id, input.key);
            self.trap_retention
                .live
                .insert((timeline, retention_id), input.live);
        }
        self.store.publish_community_rows(timeline, rows);
        self.trap_retention
            .not_retained
            .insert(abort, staged.not_retained);
    }
}

/// The coordinate of `trapped`'s invocation and the TRP1 that keeps it, under
/// a fresh salt.
fn trap_plaintext(
    trapped: TrappedMemberV1,
    row: &CommunityProfileMemberV1<'_>,
    invocation: &CommunityPreparedInvocationV1<'_>,
) -> Result<TrapPlaintextV1, Error> {
    TrapCoordinateV1::new(TrapCoordinateInputV1 {
        release_digest: row.implementation().release_digest(),
        execution_profile_digest: Hash::from_bytes(invocation.as_input().execution_profile_digest),
        host_architecture: HOST_ARCHITECTURE,
        prepared_invocation_digest: trapped.member.cin1_digest,
        trap_class: trapped.trap_class,
    })
    .and_then(|coordinate| {
        fresh_material().and_then(|salt| {
            let cin1 = invocation.to_canonical_cbor();
            RetainedTrapPlaintextV1::new(&cin1, &salt, coordinate).map(|plaintext| {
                TrapPlaintextV1 {
                    bytes: plaintext.to_canonical_cbor(),
                    coordinate_commitment: trap_coordinate_commitment_v1(&coordinate, &salt),
                }
            })
        })
    })
}

/// The COH1 of the input `retention_id` names: every field its TRN1 rebuilds.
fn trap_header(
    pass: TrapPassV1<'_>,
    retention_id: [u8; 16],
) -> Result<CommunityArtifactHeaderV1, Error> {
    CommunityArtifactHeaderV1::new(CommunityArtifactHeaderInputV1 {
        timeline: pass.pass_key.timeline(),
        generation: pass.pass_key.generation(),
        purpose: CommunityArtifactPurposeV1::ExecutionState,
        operation: CommunityArtifactOperationV1::Control(retention_id),
        record_kind: CommunityArtifactKindV1::RetainedTrapInput,
        scope_cover_digest: pass.scope_cover_digest,
        evidence_not_after_micros: pass.evidence_not_after_micros,
    })
}

/// The ARD1 row of `envelope`: private subject data with its own key as the
/// one key dependency, so erasure counts and reaches it.
fn trap_row(
    key: &VaultKeyV1,
    envelope: &[u8],
    identity: KeyIdentityV1,
) -> Result<ArtifactRegistrationCatalogRowV1, Error> {
    let intent = key.intent().as_input();
    derive_registration(key.intent(), envelope, &[], identity).and_then(|registration| {
        let fields = registration.fields();
        community_catalogue_owner_v1(intent.timeline, intent.generation).and_then(|owner| {
            ArtifactRegistrationCatalogRowV1::from_persisted(
                owner,
                fields.artifact_class,
                fields.artifact_digest,
                registration.address(),
                envelope.to_vec(),
                registration.canonical_cbor(),
            )
            .ok()
            .ok_or(Error::InvalidBinding)
        })
    })
}

/// The TRN1 of the input whose envelope `row` registers.
fn trap_record(
    pass: TrapPassV1<'_>,
    trapped: TrappedMemberV1,
    retention_id: [u8; 16],
    plaintext: &TrapPlaintextV1,
    row: &ArtifactRegistrationCatalogRowV1,
) -> Result<RetainedTrapInputV1, Error> {
    RetainedTrapInputV1::new(RetainedTrapInputFieldsV1 {
        timeline: pass.pass_key.timeline(),
        generation: pass.pass_key.generation(),
        invocation_failure_digest: trapped.invocation_failure_digest,
        member_binding_digest: trapped.member.cmb1_digest,
        coordinate_commitment: plaintext.coordinate_commitment,
        retention_id,
        scope_cover_digest: pass.scope_cover_digest,
        envelope_artifact_digest: row.artifact_digest(),
        plaintext_length: plaintext.bytes.len() as u64,
        evidence_not_after_micros: pass.evidence_not_after_micros,
    })
}
