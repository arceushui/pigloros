//! The Memory pass Reserve's record publication (#560 A4c-3c-ii; ADR-129
//! R10.7 step 5j, R11.1(4), R13.2 and R15.1(2)-(3)).
//!
//! [`MemoryCommunityDomainV1::stage_reserve`] and
//! [`MemoryCommunityDomainV1::apply_reserve`] keep the pass state, the pass
//! record and the pending entry. This is the half that publishes what a
//! Reserve commits besides them, in the one guarded step that applies them:
//!
//! - the pass's one metadata key (R15.1(2)): parent CPK1, `LifecycleControl`,
//!   the empty scope and the metadata horizon, whose request digest is the
//!   Reserve's metadata `write` request digest (R11.1(4)). The key stays
//!   encryption-open, because every later operation of the pass (Abort,
//!   Seal, Commit) seals its own CNE1 records under it, and a closed key
//!   makes each of them give 14;
//! - the failure cohort key (R15.1(3), owner decision on #560, 2026-11-26):
//!   parent CPK1, `LifecycleControl`, the pass scope set `S_pass`, the
//!   failure horizon `min(quarantine_not_after_micros, H_g)` (R15.2) and
//!   the pass CRI1's request digest, with the due members' roster indices as
//!   its slots. It stays encryption-open for the failure records an Abort
//!   protects with it;
//! - the trace cohort keys, when the key headroom allows them: a presentation
//!   trace cohort key and, unless the annotation records share the
//!   generation cohort, an annotation cohort key, both with the trace
//!   horizon and the failure cohort's scope set and slots, each
//!   encryption-open until the pass resolves;
//! - the CRI1 and the CPR1 and each key's CCI1 (the trace keys' after the
//!   failure key's), sealed under the metadata key as CNE1 records over the CSM1 cover of every pass metadata record:
//!   the CMA1 anchor `(T, G)`, the key's protection ID, no scope members and
//!   the metadata horizon;
//! - the successor CSI1 (annex §4, "Identity floor"), sealed under the same
//!   key and swapped in with the inventory generation, which advances once.
//!
//! The Reserve's own CAU1 and CAV1 (R8.1(6)) are not built here: they need
//! the `run_pass` authority decisions, which no code evaluates yet.
//!
//! A Reserve that mints a materialization publishes it here too: see
//! [`CommunityObservationPublicationV1`]. Its extractor-verified ARD1 batch is
//! the one fallible mutating step, so a refusal still leaves nothing changed.
//!
//! The writer compares the inventory generation and the CSI1 the call read,
//! as initialization's writer does, then commits keys, records, selection
//! and pass state together; a refusal before that leaves the domain
//! unchanged.

use std::collections::BTreeSet;

use pos_core::community_lifecycle::{
    CommunityArtifactAdmissionV1, CommunityArtifactKindV1, CommunityArtifactOperationV1,
    CommunityArtifactPurposeV1, CommunityCopyHolderV1, CommunityCopyInventoryInputV1,
    CommunityCopyInventoryV1, CommunityCopyStateV1, CommunityKeyIntentInputV1,
    CommunityLifecycleErrorV1 as Error, CommunityMemberSlotsV1, CommunityMetadataSchemaV1,
    CommunityMetadataScopeInputV1, CommunityMetadataScopeV1, CommunityRecordKindsV1,
    CommunityReservationRequestV1, CommunityReservationV1, CommunityScopeMembersV1,
};
use pos_core::{AuthorityTrustRootSealV1, Hash, TimelineId};
use zeroize::Zeroizing;

use super::memory_domain::MemoryCommunityDomainV1;
use super::pass_install::CommunityHorizonPolicyV1;
use super::pass_record::CommunityTraceCohortsV1;
use super::pass_writer::{community_reserve_selection_v1, CommunityStagedReserveV1};
use super::private_hash::scope_set_digest;
use super::protection::{CommunityArtifactProtectorV1, CommunityProtectionCohortV1};
use super::quarantine::CommunityQuarantineContextV1;
use super::sealer::SealedMetadataV1;
use super::vault::{fresh_identity, VaultKeyV1};

mod materialization;

pub use materialization::CommunityObservationPublicationV1;
use materialization::{MetadataRecordV1, PreparedObservationV1};

/// Preferred CBOR encoding of the empty scope-member array.
const EMPTY_SCOPE_ROWS: [u8; 1] = [0x80];

/// The trusted inputs of one Reserve's publication. None of it comes from
/// a guest.
#[derive(Clone, Copy)]
pub struct CommunityReservePublicationV1<'a> {
    /// The installed CDP1 the pass was reserved under and the domain's
    /// installed metadata policy.
    pub context: CommunityQuarantineContextV1<'a>,
    /// The Reserve's metadata `write` decision's request digest, which the
    /// pass metadata key's CKP1 keeps (R11.1(4), R15.1(2)).
    pub metadata_request_digest: Hash,
}

/// The original Reserve of one `(T, reservation_operation_id)`: its CRI1
/// and CPR1, read back from the records the Reserve sealed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityOriginalReserveV1 {
    request: Zeroizing<Vec<u8>>,
    reservation: Zeroizing<Vec<u8>>,
}

impl CommunityOriginalReserveV1 {
    /// The canonical CRI1.
    #[must_use]
    pub fn request(&self) -> &[u8] {
        &self.request
    }

    /// The canonical CPR1.
    #[must_use]
    pub fn reservation(&self) -> &[u8] {
        &self.reservation
    }
}

/// One committed Reserve's sealed records, retained under its pass metadata
/// key.
pub(super) struct CommittedReserveV1 {
    /// The protection ID of the pass metadata key that sealed `records`.
    metadata_key: [u8; 16],
    /// The pass's `H_r`, the CPR1's evidence horizon: the original evidence
    /// is expired at or after it (R13.2(4)).
    evidence_not_after_micros: u64,
    /// The sealed CRI1, the CPR1, the metadata key's CCI1 and the failure
    /// cohort key's CCI1, the CCI1 of each trace cohort key when they are
    /// provisioned, then, for a minted materialization, its CSB1, CPV1 and
    /// CAU1, each CMI1 and each cohort key's CCI1.
    records: Vec<SealedMetadataV1>,
    /// The COA1 of each record of the minted materialization, if any.
    admissions: Vec<CommunityArtifactAdmissionV1>,
    /// The protection IDs of the minted materialization's cohort keys and the
    /// trace cohort keys, which the pass's Abort and Commit close.
    cohort_keys: Vec<[u8; 16]>,
}

/// A key and its CCI1 key-vault copy descriptor.
struct KeyedV1 {
    key: VaultKeyV1,
    copy: CommunityCopyInventoryV1,
}

/// Everything one Reserve commits, staged before the writer.
struct PreparedReserveV1 {
    metadata: VaultKeyV1,
    failure: VaultKeyV1,
    /// The trace cohorts' keys, when the Reserve provisions them.
    trace: Vec<VaultKeyV1>,
    records: Vec<SealedMetadataV1>,
    selection: SealedMetadataV1,
    /// The CSI1 address the call read: the swap's expected value.
    read_selection: Hash,
    /// The inventory generation the call read (G5).
    inventory_generation: u64,
    /// The minted materialization's batch, keys and records, if any.
    observation: Option<PreparedObservationV1>,
}

impl PreparedReserveV1 {
    /// The protection ID of every key the Reserve provisions: the metadata
    /// key's, the failure cohort key's, the trace cohort keys' and the
    /// materialization's cohort keys'.
    fn key_ids(&self) -> impl Iterator<Item = [u8; 16]> + '_ {
        [&self.metadata, &self.failure]
            .into_iter()
            .chain(&self.trace)
            .map(key_id)
            .chain(
                self.observation
                    .iter()
                    .flat_map(PreparedObservationV1::key_ids),
            )
    }
}

impl MemoryCommunityDomainV1 {
    /// Publish a staged Reserve: provision its two keys, seal its records
    /// and the successor CSI1, and commit them with the pass state.
    ///
    /// Only the trusted composition root, which holds the
    /// [`AuthorityTrustRootSealV1`], publishes:
    ///
    /// ```compile_fail,E0061
    /// use pos_store::community::{
    ///     CommunityObservationPublicationV1, CommunityReservePublicationV1,
    ///     CommunityStagedReserveV1, MemoryCommunityDomainV1,
    /// };
    /// fn forge(
    ///     domain: &mut MemoryCommunityDomainV1,
    ///     staged: CommunityStagedReserveV1,
    ///     publication: CommunityReservePublicationV1<'_>,
    ///     observation: Option<CommunityObservationPublicationV1>,
    /// ) {
    ///     let _ = domain.publish_reserved_pass(staged, publication, observation);
    /// }
    /// ```
    ///
    /// # Errors
    /// Returns `InvalidBinding` for a CDP1 other than the one the pass was
    /// reserved under and for a key or Reserve record the codecs refuse,
    /// `EvidenceUnavailable` for a missing selection, key policy or pass
    /// state and for an inventory generation or CSI1 that moved since the
    /// call read them, `StaleGeneration` and `ContextClosed` as
    /// [`community_reserve_selection_v1`] gives them, `Conflict` for a key ID
    /// already in the vault and, as the apply's checks give them, `Conflict`
    /// and `PassUnresolved`, and `CapacityExhausted` when a key cannot seal.
    /// A Reserve that mints carries exactly one `observation` and one that
    /// reuses none (`InvalidBinding` otherwise). `InvalidBinding` also covers a
    /// publication that is not the token's or the Reserve's (its count, horizon,
    /// Observation CPN1 or `M_id`), a sealed CSB1, CPV1 or CAU1 that is not the
    /// batch's (including the installed profile, the pass quote, the coverage rows and
    /// the typed refs), a COA1 that does not name the CAU1, a CMI1 that does not bind
    /// the batch, a cohort key that is not scoped to the materialization or bound as
    /// its role requires, a role held twice or missing, source scopes that are not the
    /// CSB1's members and the batch's CES1 scopes, and a retained CES1 whose catalogue
    /// row is another class or digest. `EvidenceUnavailable` also covers a CAU1 or a
    /// COA1 of another inventory generation, a retained CES1 nobody catalogued and a
    /// Timeline without pass state; the first two are checked after the publication's
    /// facts, keys, scopes, coordinates and `M_id` and before the rest of its content.
    /// A sealed CSB1, CPV1 or CAU1 that is not a record is refused with the codec's
    /// error (`InvalidEncoding`, or `BoundsExceeded` for oversized bytes).
    /// `StaleFrontier` is the extractor's, for a head that is not the CRI1's expected
    /// head, and the extractor's other refusals pass through. `Conflict` also covers a
    /// registration the catalogue already holds. The domain is unchanged.
    ///
    /// The order matters: the CSI1 successor is built first, so a token
    /// staged before another Reserve published has stale ordinals and is
    /// refused with `InvalidBinding` there, before the apply's compares. A
    /// fresh token never reaches them either, because `stage_reserve`
    /// refuses a recorded identity and a second unresolved pass itself; they
    /// are the writer's backstop, reached directly through
    /// `check_reserve_publication`.
    pub fn publish_reserved_pass(
        &mut self,
        seal: &'static AuthorityTrustRootSealV1,
        staged: CommunityStagedReserveV1,
        publication: CommunityReservePublicationV1<'_>,
        observation: Option<CommunityObservationPublicationV1>,
    ) -> Result<(), Error> {
        let prepared = self.prepare_reserve_records(seal, &staged, publication, observation)?;
        self.admit_reserve_publication(&staged, &prepared)?;
        self.commit_reserve_publication(staged, prepared);
        Ok(())
    }

    /// The apply's checks, then the materialization's batch commit, the one
    /// fallible mutating step.
    fn admit_reserve_publication(
        &mut self,
        staged: &CommunityStagedReserveV1,
        prepared: &PreparedReserveV1,
    ) -> Result<(), Error> {
        self.check_reserve_publication(staged, prepared)?;
        self.commit_observation_batch(prepared)
    }

    /// The original CRI1 and CPR1 of the Reserve of `(timeline,
    /// reservation_operation_id)`, authenticated under its pass metadata
    /// key: what a lost Reserve response discovers (R8.1(7)).
    ///
    /// `sample_micros` is the discovering call's one trusted sample. At or
    /// after the pass's `H_r`, the CPR1's evidence horizon, the original
    /// evidence is expired and discovery gives 13 (R13.2(4), R10.7 step 4a).
    /// Evidence that is gone (a pass nobody reserved, a missing key, or a
    /// record that no longer opens) gives 12 first, because both records are
    /// opened before the horizon is judged; only evidence that is there and
    /// past `H_r` gives 13. A disposed original cannot also be called
    /// expired (R10.7 4a: "disposed or expired original evidence 12 or 13").
    /// A resolved pass is judged the same way.
    ///
    /// It has no production caller yet: the discovery pipeline must take the
    /// sample from the domain's own clock reservation, as every lifecycle
    /// call does.
    ///
    /// # Errors
    /// Returns `EvidenceUnavailable` for a pass nobody reserved here and
    /// for a key or record that no longer opens, whatever the sample, and
    /// `EvidenceExpired` for intact evidence at a sample at or after `H_r`.
    pub fn original_reserve(
        &self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
        sample_micros: u64,
    ) -> Result<CommunityOriginalReserveV1, Error> {
        let key = (timeline, reservation_operation_id);
        let (committed, vault) = self.reserve_vault(key)?;
        let open = |index: usize| {
            committed
                .records
                .get(index)
                .ok_or(Error::EvidenceUnavailable)
                .and_then(|sealed| vault.open(sealed))
        };
        let original = CommunityOriginalReserveV1 {
            request: open(0)?,
            reservation: open(1)?,
        };
        check_discoverable(committed, sample_micros)?;
        Ok(original)
    }

    /// The COA1 of each record of the materialization the Reserve of
    /// `(timeline, reservation_operation_id)` minted, in the order of its
    /// CMI1s: empty for a Reserve that reused an observation or that nobody
    /// published. The Commit's authority evidence reads them.
    #[must_use]
    pub fn reserve_admissions(
        &self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
    ) -> &[CommunityArtifactAdmissionV1] {
        self.reserve_publications
            .get(&(timeline, reservation_operation_id))
            .map(|committed| committed.admissions.as_slice())
            .unwrap_or_default()
    }

    /// The sealed records of a committed Reserve and the pass metadata key
    /// that seals them.
    fn reserve_vault(
        &self,
        key: (TimelineId, [u8; 16]),
    ) -> Result<(&CommittedReserveV1, &VaultKeyV1), Error> {
        let committed = self
            .reserve_publications
            .get(&key)
            .ok_or(Error::EvidenceUnavailable)?;
        self.keys
            .get(&committed.metadata_key)
            .map(|vault| (committed, vault))
            .ok_or(Error::EvidenceUnavailable)
    }

    /// Provision both keys and seal every record, leaving the domain
    /// untouched: the CDP1 must be the Reserve's (3), the CSI1 successor is
    /// built from the one the call reads, the materialization a minting
    /// Reserve carries is verified, and every record is sealed under the
    /// metadata key.
    fn prepare_reserve_records(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        staged: &CommunityStagedReserveV1,
        publication: CommunityReservePublicationV1<'_>,
        observation: Option<CommunityObservationPublicationV1>,
    ) -> Result<PreparedReserveV1, Error> {
        let (anchor, read_selection, successor) = self.reserve_successor(staged, publication)?;
        let observed =
            self.prepare_observation(seal, staged, (publication.context.profile, observation))?;
        let (mut metadata, failure, trace) = self.reserve_keys(seal, staged, &publication)?;
        let trace_copies: Vec<_> = trace
            .iter()
            .map(|trace| trace.copy.to_canonical_cbor())
            .collect();
        let trace_plaintexts: Vec<&[u8]> = trace_copies.iter().map(|copy| &copy[..]).collect();
        let inputs = SealInputsV1 {
            trace_copies: &trace_plaintexts,
            anchor,
            horizon: metadata_horizon(&publication),
            successor: &successor,
            observation: observed
                .as_ref()
                .map(|observed| observed.records.as_slice()),
        };
        let (records, selection) = self.seal_reserve(staged, (&mut metadata, &failure), &inputs)?;
        Ok(PreparedReserveV1 {
            metadata: metadata.key,
            failure: failure.key,
            trace: trace.into_iter().map(|trace| trace.key).collect(),
            records,
            selection,
            read_selection,
            inventory_generation: self.inventory_generation,
            observation: observed,
        })
    }

    /// The CMA1 anchor, the address of the CSI1 the call read and the
    /// successor CSI1, once the CDP1 is the Reserve's (3).
    fn reserve_successor(
        &self,
        staged: &CommunityStagedReserveV1,
        publication: CommunityReservePublicationV1<'_>,
    ) -> Result<SuccessorV1, Error> {
        let reservation = staged.record.reserved.reservation;
        if publication.context.profile.digest() != reservation.profile_digest {
            return Err(Error::InvalidBinding);
        }
        let (anchor, current, read_selection) = self.read_selection(publication.context)?;
        community_reserve_selection_v1(
            &current,
            staged.key.0,
            reservation.pass_key.generation(),
            staged.native_ordinal,
            staged.pass_ordinal,
        )
        .map(|successor| (anchor, read_selection, successor))
    }

    /// The pass metadata key, the failure cohort key and, when the record
    /// has trace cohorts, their one or two keys, under the installed
    /// horizons.
    fn reserve_keys(
        &self,
        seal: &'static AuthorityTrustRootSealV1,
        staged: &CommunityStagedReserveV1,
        publication: &CommunityReservePublicationV1<'_>,
    ) -> Result<ProvisionedKeysV1, Error> {
        let policy = self.pass_horizons.ok_or(Error::EvidenceUnavailable)?;
        provision_keys(seal, staged, publication, policy)
    }

    /// Seal the CRI1, the CPR1, both keys' CCI1s, the materialization's
    /// records and the successor CSI1 under the metadata key, in that order;
    /// the CSI1 is returned apart from the rest.
    fn seal_reserve(
        &self,
        staged: &CommunityStagedReserveV1,
        (metadata, failure): (&mut KeyedV1, &KeyedV1),
        inputs: &SealInputsV1<'_>,
    ) -> Result<(Vec<SealedMetadataV1>, SealedMetadataV1), Error> {
        reserve_scope(
            self.store_incarnation,
            inputs.anchor,
            &metadata.key,
            inputs.horizon,
        )
        .and_then(|scope| Self::seal_reserve_records(staged, (metadata, failure), (inputs, &scope)))
    }

    /// The reserve's records sealed under the metadata key within `scope`.
    fn seal_reserve_records(
        staged: &CommunityStagedReserveV1,
        (metadata, failure): (&mut KeyedV1, &KeyedV1),
        (inputs, scope): (&SealInputsV1<'_>, &CommunityMetadataScopeV1<'_>),
    ) -> Result<(Vec<SealedMetadataV1>, SealedMetadataV1), Error> {
        let [request, pass] = reserve_plaintexts(staged)?;
        let copies = [
            metadata.copy.to_canonical_cbor(),
            failure.copy.to_canonical_cbor(),
        ];
        let plaintexts = reserve_records(
            [
                request.as_slice(),
                pass.as_slice(),
                copies[0].as_slice(),
                copies[1].as_slice(),
            ],
            inputs,
        );
        seal_records(&mut metadata.key, scope, &plaintexts).and_then(|mut sealed| {
            let selection = sealed.pop().ok_or(Error::EvidenceUnavailable)?;
            Ok((sealed, selection))
        })
    }

    /// The writer's compares before anything is published: the apply's own
    /// refusals, every key ID fresh (`Conflict`), and the inventory generation
    /// and CSI1 the call read still being current (G5).
    ///
    /// The G5 compare cannot fire through [`Self::publish_reserved_pass`],
    /// which holds `&mut self` from the read to the commit; it guards a
    /// future caller that stages and commits in separate guarded steps, and
    /// is tested by a direct call.
    fn check_reserve_publication(
        &self,
        staged: &CommunityStagedReserveV1,
        prepared: &PreparedReserveV1,
    ) -> Result<(), Error> {
        self.check_apply_reserve(staged)?;
        self.check_fresh_keys(prepared)?;
        let current = self
            .selection
            .as_ref()
            .map(|(_, sealed)| sealed.address)
            .or_else(|| {
                self.bootstrap
                    .as_ref()
                    .map(|record| record.selection.address)
            });
        if self.inventory_generation != prepared.inventory_generation
            || current != Some(prepared.read_selection)
        {
            return Err(Error::EvidenceUnavailable);
        }
        Ok(())
    }

    /// Every key's protection ID, the two keys', the trace cohort keys' and
    /// the materialization's cohort keys', is distinct and none is in the vault already: a reused
    /// host-allocated ID would overwrite a live key, and with it an earlier
    /// pass's records (`Conflict`).
    fn check_fresh_keys(&self, prepared: &PreparedReserveV1) -> Result<(), Error> {
        let ids: Vec<[u8; 16]> = prepared.key_ids().collect();
        let distinct: BTreeSet<[u8; 16]> = ids.iter().copied().collect();
        if distinct.len() != ids.len() || ids.iter().any(|id| self.keys.contains_key(id)) {
            Err(Error::Conflict)
        } else {
            Ok(())
        }
    }

    /// Retain the materialization's cohort keys open in the vault and give
    /// back its COA1s and the keys' protection IDs (none for a Reserve that
    /// reuses).
    fn retain_cohorts(
        &mut self,
        observation: Option<PreparedObservationV1>,
    ) -> (Vec<CommunityArtifactAdmissionV1>, Vec<[u8; 16]>) {
        observation.map_or_else(Default::default, |observation| {
            let ids = observation
                .cohorts
                .into_iter()
                .map(|cohort| {
                    let id = key_id(&cohort);
                    self.keys.insert(id, cohort);
                    id
                })
                .collect();
            (observation.admissions, ids)
        })
    }

    /// Retain `keys` open in the vault and give back their protection IDs.
    fn retain_keys(&mut self, keys: Vec<VaultKeyV1>) -> Vec<[u8; 16]> {
        keys.into_iter()
            .map(|key| {
                let id = key_id(&key);
                self.keys.insert(id, key);
                id
            })
            .collect()
    }

    /// The keys the Reserve of `key` has provisioned: its metadata and
    /// failure keys and its cohort keys; none for a Reserve nobody published.
    pub(super) fn reserve_provisioned_keys(&self, key: (TimelineId, [u8; 16])) -> u64 {
        self.reserve_publications
            .get(&key)
            .map_or(0, |committed| 2 + committed.cohort_keys.len() as u64)
    }

    /// The atomic commit: the keys stay open, the successor CSI1 is the
    /// selection from now on, the inventory generation advances once and
    /// the pass state, record and pending entry are applied.
    fn commit_reserve_publication(
        &mut self,
        staged: CommunityStagedReserveV1,
        prepared: PreparedReserveV1,
    ) {
        let (metadata_id, failure_id) = (key_id(&prepared.metadata), key_id(&prepared.failure));
        self.keys.insert(metadata_id, prepared.metadata);
        self.keys.insert(failure_id, prepared.failure);
        let (admissions, mut cohort_keys) = self.retain_cohorts(prepared.observation);
        cohort_keys.extend(self.retain_keys(prepared.trace));
        self.selection = Some((metadata_id, prepared.selection));
        self.inventory_generation += 1;
        let registered: Vec<Hash> = admissions
            .iter()
            .map(|admission| admission.as_input().registration_address)
            .collect();
        let timeline = staged.key.0;
        self.reserve_publications.insert(
            staged.key,
            CommittedReserveV1 {
                metadata_key: metadata_id,
                evidence_not_after_micros: staged
                    .record
                    .reserved
                    .reservation
                    .evidence_not_after_micros,
                records: prepared.records,
                admissions,
                cohort_keys,
            },
        );
        self.publish_reserve(staged);
        self.pass_states
            .entry(timeline)
            .and_modify(|state| state.registrations.extend(registered));
    }

    /// The pass is terminal: the cohort keys its Reserve published never
    /// encrypt again.
    pub(super) fn close_reserve_cohort_keys(&mut self, key: (TimelineId, [u8; 16])) {
        let cohorts = self
            .reserve_publications
            .get(&key)
            .map(|committed| committed.cohort_keys.as_slice())
            .unwrap_or_default();
        for (_, vault) in self.keys.iter_mut().filter(|(id, _)| cohorts.contains(id)) {
            vault.close();
        }
    }

    /// Retain `cohort_keys` as the cohort keys of the Reserve `key`, which a
    /// fixture without a published Reserve has none of. Test seam.
    #[cfg(test)]
    pub(super) fn retain_reserve_cohort_keys_for_test(
        &mut self,
        key: (TimelineId, [u8; 16]),
        cohort_keys: Vec<[u8; 16]>,
    ) {
        self.reserve_publications.insert(
            key,
            CommittedReserveV1 {
                metadata_key: [0; 16],
                evidence_not_after_micros: 0,
                records: Vec::new(),
                admissions: Vec::new(),
                cohort_keys,
            },
        );
    }
}

/// The protection ID of `key`.
const fn key_id(key: &VaultKeyV1) -> [u8; 16] {
    key.intent().as_input().protection_operation_id
}

/// The Reserve's original evidence is not expired at `sample_micros`: its
/// `H_r` is after the sample (`EvidenceExpired` otherwise).
const fn check_discoverable(
    committed: &CommittedReserveV1,
    sample_micros: u64,
) -> Result<(), Error> {
    if sample_micros >= committed.evidence_not_after_micros {
        Err(Error::EvidenceExpired)
    } else {
        Ok(())
    }
}

/// The NMP1 metadata horizon: the metadata key's and every CNE1 record's.
const fn metadata_horizon(publication: &CommunityReservePublicationV1<'_>) -> u64 {
    publication
        .context
        .binding
        .metadata_policy
        .as_input()
        .metadata_not_after_micros
}

/// The CMA1 anchor, the CSI1 address the call read and the successor CSI1.
type SuccessorV1 = ((TimelineId, [u8; 16]), Hash, Zeroizing<Vec<u8>>);

/// What a Reserve's sealed records are built from beyond the staged pass.
struct SealInputsV1<'a> {
    /// The CMA1 anchor `(T, G)`.
    anchor: (TimelineId, [u8; 16]),
    /// The metadata horizon.
    horizon: u64,
    /// The successor CSI1 plaintext.
    successor: &'a [u8],
    /// The trace cohort keys' CCI1 plaintexts, if the Reserve provisions them.
    trace_copies: &'a [&'a [u8]],
    /// The materialization's metadata plaintexts, if the Reserve mints.
    observation: Option<&'a [MetadataRecordV1]>,
}

/// The Reserve's metadata records in sealing order: the CRI1, the CPR1, the
/// metadata and failure keys' CCI1s, the trace keys' CCI1s when it has them, the
/// materialization's records and the successor CSI1.
fn reserve_records<'a>(
    [request, pass, metadata_copy, failure_copy]: [&'a [u8]; 4],
    inputs: &'a SealInputsV1<'a>,
) -> Vec<(CommunityMetadataSchemaV1, &'a [u8])> {
    let mut plaintexts: Vec<(CommunityMetadataSchemaV1, &[u8])> = vec![
        (CommunityMetadataSchemaV1::Cri1, request),
        (CommunityMetadataSchemaV1::Cpr1, pass),
        (CommunityMetadataSchemaV1::Cci1, metadata_copy),
        (CommunityMetadataSchemaV1::Cci1, failure_copy),
    ];
    plaintexts.extend(
        inputs
            .trace_copies
            .iter()
            .map(|copy| (CommunityMetadataSchemaV1::Cci1, *copy)),
    );
    plaintexts.extend(
        inputs
            .observation
            .unwrap_or(&[])
            .iter()
            .map(|(schema, plaintext)| (*schema, plaintext.as_slice())),
    );
    plaintexts.push((CommunityMetadataSchemaV1::Csi1, inputs.successor));
    plaintexts
}

/// The metadata key, the failure cohort key and the trace cohort keys a
/// Reserve provisions, each with its CCI1.
type ProvisionedKeysV1 = (KeyedV1, KeyedV1, Vec<KeyedV1>);

/// The pass metadata key, the failure cohort key and, when the record has
/// trace cohorts, their keys, each with its CCI1.
fn provision_keys(
    seal: &'static AuthorityTrustRootSealV1,
    staged: &CommunityStagedReserveV1,
    publication: &CommunityReservePublicationV1<'_>,
    policy: CommunityHorizonPolicyV1,
) -> Result<ProvisionedKeysV1, Error> {
    provision_metadata_key(staged, publication).and_then(|metadata| {
        provision_failure_key(seal, staged, policy).and_then(|failure| {
            provision_trace_keys(seal, staged, policy).map(|trace| (metadata, failure, trace))
        })
    })
}

/// The pass metadata key and its CCI1 (R11.1(4), R15.1(2)).
fn provision_metadata_key(
    staged: &CommunityStagedReserveV1,
    publication: &CommunityReservePublicationV1<'_>,
) -> Result<KeyedV1, Error> {
    let reserved = &staged.record.reserved;
    let pass_key = reserved.reservation.pass_key;
    let parent = CommunityArtifactOperationV1::Pass(pass_key);
    let horizon = metadata_horizon(publication);
    VaultKeyV1::provision(CommunityKeyIntentInputV1 {
        protection_operation_id: reserved.metadata_key,
        parent_operation: parent,
        timeline: pass_key.timeline(),
        generation: pass_key.generation(),
        purpose: CommunityArtifactPurposeV1::LifecycleControl,
        scope_set_digest: scope_set_digest(&EMPTY_SCOPE_ROWS),
        evidence_not_after_micros: horizon,
        allowed_record_kinds: CommunityRecordKindsV1::empty()
            .with(CommunityArtifactKindV1::LifecycleControl),
        member_slots: CommunityMemberSlotsV1::empty(),
        material_fingerprint: Hash::zero(),
        authority_request_digest: publication.metadata_request_digest,
    })
    .and_then(|key| {
        fresh_identity()
            .and_then(|copy_id| {
                CommunityCopyInventoryV1::new(CommunityCopyInventoryInputV1 {
                    copy_id,
                    revision: 1,
                    predecessor: None,
                    parent_operation: parent,
                    timeline: pass_key.timeline(),
                    generation: pass_key.generation(),
                    holder: CommunityCopyHolderV1::KeyVault,
                    holder_digest: key.intent().digest(),
                    purpose: CommunityArtifactPurposeV1::LifecycleControl,
                    scope_set_digest: scope_set_digest(&EMPTY_SCOPE_ROWS),
                    object_commitment: None,
                    state: CommunityCopyStateV1::Owned,
                    deadline_micros: horizon,
                })
            })
            .map(|copy| KeyedV1 { key, copy })
    })
}

/// The failure cohort key and its CCI1 (R15.1(3)), through the protector
/// that provisions every cohort key.
fn provision_failure_key(
    seal: &'static AuthorityTrustRootSealV1,
    staged: &CommunityStagedReserveV1,
    policy: CommunityHorizonPolicyV1,
) -> Result<KeyedV1, Error> {
    failure_cohort(staged, policy).and_then(|cohort| {
        CommunityArtifactProtectorV1::provision_identified(
            seal,
            cohort,
            staged.record.reserved.failure_cohort_key,
        )
        .map(|protector| {
            let (key, copy) = protector.into_parts();
            KeyedV1 { key, copy }
        })
    })
}

/// The trace cohort keys and their CCI1s, if the record has trace cohorts.
fn provision_trace_keys(
    seal: &'static AuthorityTrustRootSealV1,
    staged: &CommunityStagedReserveV1,
    policy: CommunityHorizonPolicyV1,
) -> Result<Vec<KeyedV1>, Error> {
    staged
        .record
        .reserved
        .trace_cohorts
        .map_or(Ok(Vec::new()), |trace| {
            trace_cohorts(staged, policy, trace).and_then(|cohorts| {
                cohorts
                    .into_iter()
                    .map(|(id, cohort)| {
                        CommunityArtifactProtectorV1::provision_identified(seal, cohort, id).map(
                            |protector| {
                                let (key, copy) = protector.into_parts();
                                KeyedV1 { key, copy }
                            },
                        )
                    })
                    .collect()
            })
        })
}

/// The protection ID and cohort of each trace cohort key.
///
/// The presentation trace cohort comes first, then the annotation cohort when
/// it has a key. Both take the failure cohort's scope set and members and end
/// at the trace horizon.
fn trace_cohorts(
    staged: &CommunityStagedReserveV1,
    policy: CommunityHorizonPolicyV1,
    trace: CommunityTraceCohortsV1,
) -> Result<Vec<([u8; 16], CommunityProtectionCohortV1)>, Error> {
    failure_cohort(staged, policy).map(|failure| {
        let cohort = |purpose, kind| CommunityProtectionCohortV1 {
            purpose,
            allowed_record_kinds: CommunityRecordKindsV1::empty()
                .with(kind)
                .with(CommunityArtifactKindV1::ClassificationProof),
            evidence_not_after_micros: trace.horizon_micros,
            ..failure
        };
        let presentation = cohort(
            CommunityArtifactPurposeV1::PresentationTrace,
            CommunityArtifactKindV1::TraceAnnotation,
        );
        let annotation = cohort(
            CommunityArtifactPurposeV1::ExecutionState,
            CommunityArtifactKindV1::ExecutionProvenance,
        );
        std::iter::once((trace.presentation_key, presentation))
            .chain(trace.annotation_key.map(|id| (id, annotation)))
            .collect()
    })
}

/// The failure cohort of a pass: its scope set and the pass CSB1 as cover,
/// the failure horizon (R15.2) and the due members' slots (owner decision
/// on #560, 2026-11-26).
///
/// R15.1(3) allows kind 6 (`LifecycleControl`) only. The key also allows
/// kind 8 (`ClassificationProof`), which the protector and the extractor
/// require of every cohort key for its CAR1 proof envelopes (erratum
/// candidate).
fn failure_cohort(
    staged: &CommunityStagedReserveV1,
    policy: CommunityHorizonPolicyV1,
) -> Result<CommunityProtectionCohortV1, Error> {
    let reserved = &staged.record.reserved;
    let pass_key = reserved.reservation.pass_key;
    reserved
        .members
        .iter()
        .map(|member| u16::try_from(member.roster_index).map_err(|_| Error::InvalidBinding))
        .collect::<Result<Vec<u16>, Error>>()
        .and_then(|slots| CommunityMemberSlotsV1::new(&slots))
        .map(|member_slots| CommunityProtectionCohortV1 {
            parent_operation: CommunityArtifactOperationV1::Pass(pass_key),
            timeline: pass_key.timeline(),
            generation: pass_key.generation(),
            purpose: CommunityArtifactPurposeV1::LifecycleControl,
            scope_set_digest: staged.failure_scope,
            // The pass CSB1 digest covers the records this key protects when
            // an Abort protects them; the Reserve protects none with it.
            scope_cover_digest: Hash::zero(),
            evidence_not_after_micros: policy
                .retention
                .quarantine_not_after_micros
                .min(reserved.generation_horizon_micros),
            allowed_record_kinds: CommunityRecordKindsV1::empty()
                .with(CommunityArtifactKindV1::LifecycleControl)
                .with(CommunityArtifactKindV1::ClassificationProof),
            member_slots,
            authority_request_digest: staged.request.authority_request_digest,
        })
}

/// The CSM1 cover of every metadata record the Reserve seals: the CMA1
/// anchor `(T, G)`, the metadata key's protection ID, no scope members and
/// the metadata horizon.
pub(super) fn reserve_scope(
    store_incarnation: [u8; 16],
    anchor: (TimelineId, [u8; 16]),
    key: &VaultKeyV1,
    metadata_horizon: u64,
) -> Result<CommunityMetadataScopeV1<'static>, Error> {
    CommunityMetadataScopeV1::new(CommunityMetadataScopeInputV1 {
        store_incarnation,
        metadata_anchor_timeline: anchor.0,
        metadata_anchor_generation: anchor.1,
        protection_operation_id: key.intent().as_input().protection_operation_id,
        scope_members: CommunityScopeMembersV1::from_members(&[]),
        metadata_not_after_micros: metadata_horizon,
    })
}

/// The canonical CRI1 and CPR1 of the pass.
fn reserve_plaintexts(staged: &CommunityStagedReserveV1) -> Result<[Zeroizing<Vec<u8>>; 2], Error> {
    let request = CommunityReservationRequestV1::new(staged.request)?;
    let reservation = CommunityReservationV1::new(staged.record.reserved.reservation)?;
    Ok([request.to_canonical_cbor(), reservation.to_canonical_cbor()])
}

/// Seal each record under `key`, in order.
fn seal_records(
    key: &mut VaultKeyV1,
    scope: &CommunityMetadataScopeV1<'_>,
    records: &[(CommunityMetadataSchemaV1, &[u8])],
) -> Result<Vec<SealedMetadataV1>, Error> {
    records
        .iter()
        .map(|(schema, plaintext)| key.seal(scope, *schema, plaintext))
        .collect()
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(super) mod tests;
