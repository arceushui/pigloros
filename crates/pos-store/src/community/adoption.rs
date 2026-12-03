//! What a committed pass hands the runtime, and the record of a retired
//! cell's disposal.
//!
//! [`CommunityAdoptionV1`] is single use: it has no `Clone` and its State
//! buffers leave only by `into_members`, which wipes them when they drop. It
//! is minted from a committed pass, so its Timeline, generation, head and Tick
//! are the store's, never the caller's. Minting itself is repeatable: the
//! Commit pipeline that calls it bounds it to once per Commit.
//!
//! The pass metadata key is closed for encryption at the Commit except for
//! the `Disposed` CCI1 of each retired cell, which
//! [`MemoryCommunityDomainV1::seal_disposed_cells`] seals after the swap and
//! the wipe.

use std::collections::BTreeSet;

use pos_core::community_lifecycle::{
    CommunityArtifactOperationV1, CommunityCopyHolderV1, CommunityCopyInventoryV1,
    CommunityCopyStateV1, CommunityLifecycleErrorV1 as Error, CommunityMetadataScopeV1,
    CommunityPassFrontierV1, CommunityPassKeyV1, COMMUNITY_MAXIMUM_ROSTER_V1,
};
use pos_core::{Hash, TimelineId};
use zeroize::Zeroizing;

use super::pass_publish::reserve_scope;
use super::pass_record::{CommunityPassRecordV1, CommunityPassStatusV1};
use super::sealer::SealedMetadataV1;
use super::MemoryCommunityDomainV1;

/// One invoked member's committed State and progress.
pub struct CommunityAdoptedMemberV1 {
    /// The member's rank in the selected head.
    pub roster_index: usize,
    /// The validated CSC1 bytes, wiped when dropped.
    pub state: Zeroizing<Vec<u8>>,
    /// `H(CMS1)` of the member's new progress.
    pub progress_digest: Hash,
}

/// The single-use token that moves a committed pass into the runtime's
/// member cells.
#[must_use = "an adoption that is dropped adopts nothing and wipes its State"]
pub struct CommunityAdoptionV1 {
    timeline: TimelineId,
    generation: [u8; 16],
    head_digest: Hash,
    host_tick: u64,
    members: Vec<CommunityAdoptedMemberV1>,
}

impl CommunityAdoptionV1 {
    /// T.
    #[must_use]
    pub const fn timeline(&self) -> TimelineId {
        self.timeline
    }

    /// G.
    #[must_use]
    pub const fn generation(&self) -> [u8; 16] {
        self.generation
    }

    /// `H(CSH1)` of the committed head.
    #[must_use]
    pub const fn head_digest(&self) -> Hash {
        self.head_digest
    }

    /// The committed host Tick of T.
    #[must_use]
    pub const fn host_tick(&self) -> u64 {
        self.host_tick
    }

    /// Consume the token into its members, in ascending roster order.
    #[must_use]
    pub fn into_members(self) -> Vec<CommunityAdoptedMemberV1> {
        self.members
    }
}

/// Whether the members are strictly ascending roster ranks inside the roster.
fn in_roster_order(members: &[CommunityAdoptedMemberV1]) -> bool {
    members
        .iter()
        .all(|member| member.roster_index < COMMUNITY_MAXIMUM_ROSTER_V1)
        && members
            .windows(2)
            .all(|pair| pair[0].roster_index < pair[1].roster_index)
}

/// Whether `copies` are new `Disposed` retired cells of the pass `pass`, with
/// no copy listed twice or already `recorded`, and together with what is
/// recorded no more than the roster holds.
fn fresh_disposals(
    copies: &[CommunityCopyInventoryV1],
    pass: CommunityArtifactOperationV1,
    recorded: &[([u8; 16], SealedMetadataV1)],
) -> bool {
    let mut seen = BTreeSet::new();
    recorded.len() + copies.len() <= COMMUNITY_MAXIMUM_ROSTER_V1
        && copies.iter().all(|copy| {
            let copy = copy.as_input();
            copy.holder == CommunityCopyHolderV1::RetiredCell
                && copy.state == CommunityCopyStateV1::Disposed
                && copy.parent_operation == pass
                && seen.insert(copy.copy_id)
                && recorded.iter().all(|(id, _)| *id != copy.copy_id)
        })
}

impl MemoryCommunityDomainV1 {
    /// The committed pass of `(timeline, reservation_operation_id)`.
    fn committed_pass(
        &self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
    ) -> Result<&CommunityPassRecordV1, Error> {
        self.pass_record(timeline, reservation_operation_id)
            .filter(|record| record.status == CommunityPassStatusV1::Committed)
            .ok_or(Error::InvalidBinding)
    }

    /// Mint the adoption of the committed pass of `(timeline,
    /// reservation_operation_id)` over the States of its invoked members.
    ///
    /// Minting is repeatable; the Commit pipeline that calls it bounds it to
    /// one token per Commit.
    ///
    /// # Errors
    /// `InvalidBinding` for a pass that is not committed or members that are
    /// not strictly ascending ranks inside the roster, `EvidenceUnavailable`
    /// for a Timeline with no selected view that agrees with its pass state,
    /// and `Conflict` for a pass that is no longer T's selected frontier.
    pub fn adopt_committed_pass(
        &self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
        members: Vec<CommunityAdoptedMemberV1>,
    ) -> Result<CommunityAdoptionV1, Error> {
        let pass_key = self
            .committed_pass(timeline, reservation_operation_id)?
            .reserved
            .reservation
            .pass_key;
        let view = self
            .agreed_view(timeline)
            .ok_or(Error::EvidenceUnavailable)?;
        if view.frontier != CommunityPassFrontierV1::Committed(pass_key) {
            return Err(Error::Conflict);
        }
        if !in_roster_order(&members) {
            return Err(Error::InvalidBinding);
        }
        Ok(CommunityAdoptionV1 {
            timeline,
            generation: pass_key.generation(),
            head_digest: view.head_digest,
            host_tick: self.committed_host_tick(timeline),
            members,
        })
    }

    /// Whether `scope` is exactly the CSM1 cover the pass's Reserve sealed
    /// under.
    fn is_pass_cover(
        &self,
        timeline: TimelineId,
        pass_key: CommunityPassKeyV1,
        metadata_key: [u8; 16],
        scope: &CommunityMetadataScopeV1<'_>,
    ) -> Result<bool, Error> {
        self.keys
            .get(&metadata_key)
            .ok_or(Error::InvalidBinding)
            .and_then(|vault| {
                reserve_scope(
                    self.store_incarnation,
                    (timeline, pass_key.generation()),
                    vault,
                    vault.intent().as_input().evidence_not_after_micros,
                )
            })
            .map(|expected| expected.digest() == scope.digest())
    }

    /// Seal one `Disposed` CCI1 per retired cell of the committed pass under
    /// its pass metadata key, which the Commit closed for every other record.
    ///
    /// Returns the address of each sealed record. A refusal retains no
    /// record, but a seal that fails after earlier ones in the same call
    /// leaves their credits spent.
    ///
    /// # Errors
    /// `InvalidBinding` for a pass that is not committed, a key that is not
    /// disposal-only, a scope that is not exactly the pass's metadata cover,
    /// a copy that is not a `Disposed` retired cell of this pass, a copy
    /// listed twice or already recorded, or more cells than the roster holds,
    /// and `CapacityExhausted` when the key is out of credits.
    pub fn seal_disposed_cells(
        &mut self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
        scope: &CommunityMetadataScopeV1<'_>,
        copies: &[CommunityCopyInventoryV1],
    ) -> Result<Vec<Hash>, Error> {
        let key = (timeline, reservation_operation_id);
        let record = self.committed_pass(timeline, reservation_operation_id)?;
        let metadata_key = record.reserved.metadata_key;
        let pass_key = record.reserved.reservation.pass_key;
        let recorded = self.disposed_cells.get(&key).map_or(&[][..], Vec::as_slice);
        let admitted = fresh_disposals(
            copies,
            CommunityArtifactOperationV1::Pass(pass_key),
            recorded,
        ) && self.is_pass_cover(timeline, pass_key, metadata_key, scope)?;
        let vault = self
            .keys
            .get_mut(&metadata_key)
            .filter(|vault| admitted && vault.is_disposal_only())
            .ok_or(Error::InvalidBinding)?;
        let sealed: Vec<([u8; 16], SealedMetadataV1)> = copies
            .iter()
            .map(|copy| {
                vault
                    .seal_disposal(scope, copy)
                    .map(|sealed| (copy.as_input().copy_id, sealed))
            })
            .collect::<Result<_, _>>()?;
        let addresses = sealed.iter().map(|(_, sealed)| sealed.address).collect();
        self.disposed_cells.entry(key).or_default().extend(sealed);
        Ok(addresses)
    }

    /// The addresses of the `Disposed` CCI1s sealed for the pass of
    /// `(timeline, reservation_operation_id)`, in sealing order.
    #[must_use]
    pub fn disposed_cell_records(
        &self,
        timeline: TimelineId,
        reservation_operation_id: [u8; 16],
    ) -> Vec<Hash> {
        self.disposed_cells
            .get(&(timeline, reservation_operation_id))
            .map(|sealed| sealed.iter().map(|(_, sealed)| sealed.address).collect())
            .unwrap_or_default()
    }
}
