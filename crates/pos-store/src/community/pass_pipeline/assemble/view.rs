//! The read-only view of a Timeline's selected state that a pass is planned
//! over: the generation, the selected head, the counters and the progress
//! records the sealed initialization and the Committed passes hold.

use pos_core::community_lifecycle::{
    CommunityGenerationAdmissionV1, CommunityGraphRootV1, CommunityHostProgressV1,
    CommunityInitializationRequestV1, CommunityLifecycleErrorV1 as Error,
    CommunityMemberProgressV1, CommunityMetadataEnvelopeV1, CommunityMetadataSchemaV1 as Schema,
    CommunityPassFrontierV1, CommunitySharedCountsV1,
};
use pos_core::{Hash, TimelineId};
use zeroize::Zeroizing;

use super::super::super::initialize::CommittedInitializationV1;
use super::super::super::memory_domain::MemoryCommunityDomainV1;
use super::super::super::pass_planner::{CommunityPassMemberViewV1, CommunityPassViewV1};
use super::super::super::sealer::SealedMetadataV1;

/// One decrypted record of a generation's chain.
type Opened = (Schema, Zeroizing<Vec<u8>>);

/// T's selected state as the planner reads it.
pub(in crate::community) struct PassReadV1 {
    pub(super) generation: [u8; 16],
    pub(super) head: Hash,
    pub(super) counters: CommunitySharedCountsV1,
    pub(super) next_ordinal: u64,
    progress: CommunityHostProgressV1,
    members: Vec<CommunityPassMemberViewV1>,
    unresolved_pass: bool,
    root_not_after_micros: u64,
}

impl PassReadV1 {
    /// The planner's view. No other operation is active under the guard the
    /// call takes.
    pub(in crate::community) fn view(&self) -> CommunityPassViewV1<'_> {
        CommunityPassViewV1 {
            host_progress: &self.progress,
            members: &self.members,
            operation_active: false,
            unresolved_pass: self.unresolved_pass,
            selected_root_not_after_micros: self.root_not_after_micros,
        }
    }
}

impl MemoryCommunityDomainV1 {
    /// Read T's selected state.
    ///
    /// # Errors
    /// `EvidenceUnavailable` for a Timeline with no initialized, agreed
    /// selected head and for a record that cannot be opened or decoded.
    pub(in crate::community) fn pass_read(
        &self,
        timeline: TimelineId,
    ) -> Result<PassReadV1, Error> {
        let state = self
            .pass_states
            .get(&timeline)
            .ok_or(Error::EvidenceUnavailable)?;
        let frontier = self
            .agreed_view(timeline)
            .map(|selected| selected.frontier)
            .ok_or(Error::EvidenceUnavailable)?;
        self.chain(timeline, state.generation).and_then(|chain| {
            Ok(PassReadV1 {
                generation: state.generation,
                head: state.head,
                counters: state.counters,
                next_ordinal: state
                    .highest_pass_ordinal
                    .checked_add(1)
                    .ok_or(Error::CapacityExhausted)?,
                progress: host_progress(&chain)?,
                members: member_views(&chain)?,
                unresolved_pass: self.unresolved_pass(timeline).is_some(),
                root_not_after_micros: root_horizon(&chain, frontier)?,
            })
        })
    }

    /// The initialization that admitted `generation`, then the Committed
    /// passes of it in ordinal order, as the records the view reads.
    fn chain(&self, timeline: TimelineId, generation: [u8; 16]) -> Result<Vec<Opened>, Error> {
        let (committed, key) = self.admitting_initialization(timeline, generation)?;
        let mut chain = self.open_wanted(key, committed.records.iter())?;
        for commit in self.committed_passes(timeline, generation) {
            chain.extend(self.open_wanted(commit.0, commit.1.iter().copied())?);
        }
        Ok(chain)
    }

    fn admitting_initialization(
        &self,
        timeline: TimelineId,
        generation: [u8; 16],
    ) -> Result<(&CommittedInitializationV1, [u8; 16]), Error> {
        self.initializations
            .iter()
            .filter(|((initialized, _), _)| *initialized == timeline)
            .map(|(_, committed)| committed)
            .find(|committed| self.admits(committed, generation))
            .map(|committed| (committed, committed.metadata_key))
            .ok_or(Error::EvidenceUnavailable)
    }

    fn admits(&self, committed: &CommittedInitializationV1, generation: [u8; 16]) -> bool {
        committed
            .records
            .last()
            .and_then(|sealed| self.open_sealed(committed.metadata_key, sealed).ok())
            .and_then(|(_, bytes)| CommunityGenerationAdmissionV1::from_canonical_cbor(&bytes).ok())
            .is_some_and(|admission| admission.as_input().generation == generation)
    }

    /// The sealed records of each Committed pass of `(T, G)`, in ordinal
    /// order, with the key that sealed them.
    fn committed_passes(
        &self,
        timeline: TimelineId,
        generation: [u8; 16],
    ) -> Vec<([u8; 16], Vec<&SealedMetadataV1>)> {
        let mut passes: Vec<(u64, [u8; 16], Vec<&SealedMetadataV1>)> = self
            .pass_commits
            .range((timeline, [0; 16])..=(timeline, [0xff; 16]))
            .filter_map(|(key, commit)| {
                let pass = self.pass_records.get(key)?.reserved.reservation.pass_key;
                (pass.generation() == generation).then(|| {
                    (
                        pass.ordinal(),
                        commit.metadata_key,
                        commit.records.iter().map(|(_, sealed)| sealed).collect(),
                    )
                })
            })
            .collect();
        passes.sort_by_key(|pass| pass.0);
        passes
            .into_iter()
            .map(|(_, key, records)| (key, records))
            .collect()
    }

    fn open_sealed(&self, key: [u8; 16], sealed: &SealedMetadataV1) -> Result<Opened, Error> {
        let schema = CommunityMetadataEnvelopeV1::from_canonical_cbor(&sealed.envelope)
            .map(|framed| framed.schema())?;
        self.keys
            .get(&key)
            .ok_or(Error::EvidenceUnavailable)
            .and_then(|vault| vault.open(sealed))
            .map(|plaintext| (schema, plaintext))
    }

    /// The records of `sealed` whose schemas the view reads, opened.
    fn open_wanted<'s>(
        &self,
        key: [u8; 16],
        sealed: impl Iterator<Item = &'s SealedMetadataV1>,
    ) -> Result<Vec<Opened>, Error> {
        let mut opened = Vec::new();
        for record in sealed {
            let schema = CommunityMetadataEnvelopeV1::from_canonical_cbor(&record.envelope)
                .map(|framed| framed.schema())?;
            if WANTED.contains(&schema) {
                opened.push(self.open_sealed(key, record)?);
            }
        }
        Ok(opened)
    }
}

/// The schemas the view reads.
const WANTED: [Schema; 5] = [
    Schema::Cgi1,
    Schema::Cms1,
    Schema::Cst1,
    Schema::Cgr1,
    Schema::Cga1,
];

fn last_of(chain: &[Opened], schema: Schema) -> Result<&[u8], Error> {
    chain
        .iter()
        .rev()
        .find(|(found, _)| *found == schema)
        .map(|(_, bytes)| bytes.as_slice())
        .ok_or(Error::EvidenceUnavailable)
}

fn host_progress(chain: &[Opened]) -> Result<CommunityHostProgressV1, Error> {
    last_of(chain, Schema::Cst1).and_then(CommunityHostProgressV1::from_canonical_cbor)
}

/// The generation's roster in CGI1 order, each with its latest CMS1's last
/// step time.
fn member_views(chain: &[Opened]) -> Result<Vec<CommunityPassMemberViewV1>, Error> {
    let progress = chain
        .iter()
        .filter(|(schema, _)| *schema == Schema::Cms1)
        .map(|(_, bytes)| {
            CommunityMemberProgressV1::from_canonical_cbor(bytes).map(|record| {
                let fields = record.as_input();
                (
                    fields.member_binding_digest,
                    fields.last_step_simulation_time,
                )
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let request = last_of(chain, Schema::Cgi1)
        .and_then(CommunityInitializationRequestV1::from_canonical_cbor)?;
    Ok(request
        .as_input()
        .member_binding_digests
        .iter()
        .map(|digest| CommunityPassMemberViewV1 {
            member_binding_digest: digest,
            last_step_simulation_time: progress
                .iter()
                .rev()
                .find(|(member, _)| *member == digest)
                .and_then(|(_, time)| *time),
        })
        .collect())
}

/// The selected root's `evidence_not_after`: the CGA1's for the Initial
/// frontier and the latest CGR1's for a Committed one.
fn root_horizon(chain: &[Opened], frontier: CommunityPassFrontierV1) -> Result<u64, Error> {
    match frontier {
        CommunityPassFrontierV1::Initial => last_of(chain, Schema::Cga1)
            .and_then(CommunityGenerationAdmissionV1::from_canonical_cbor)
            .map(|admission| admission.as_input().evidence_not_after_micros),
        CommunityPassFrontierV1::Committed(_) => last_of(chain, Schema::Cgr1)
            .and_then(CommunityGraphRootV1::from_canonical_cbor)
            .map(|root| root.as_input().evidence_not_after_micros),
    }
}
