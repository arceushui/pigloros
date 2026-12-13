//! The read-only view of a Timeline's selected state that a pass is planned
//! over: the generation, the selected head, the counters and the progress
//! records the sealed initialization and the Committed passes hold.

use std::collections::BTreeMap;

use pos_core::community_lifecycle::{
    CommunityGenerationAdmissionV1, CommunityGraphCountsV1, CommunityGraphRootV1,
    CommunityHostProgressV1, CommunityInitializationRequestV1, CommunityLifecycleErrorV1 as Error,
    CommunityMemberHeadV1, CommunityMemberProgressV1, CommunityMetadataEnvelopeV1,
    CommunityMetadataSchemaV1 as Schema, CommunityPassFrontierV1, CommunityPassKeyV1,
    CommunitySelectedHeadV1, CommunitySharedCountsV1,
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
pub(super) struct PassReadV1 {
    pub(super) generation: [u8; 16],
    pub(super) head: Hash,
    pub(super) counters: CommunitySharedCountsV1,
    pub(super) next_ordinal: u64,
    pub(super) heads: Vec<CommunityMemberHeadV1>,
    pub(super) graph_counts: CommunityGraphCountsV1,
    progress: CommunityHostProgressV1,
    members: Vec<CommunityPassMemberViewV1>,
    unresolved_pass: bool,
    root_not_after_micros: u64,
}

impl PassReadV1 {
    /// The planner's view. No other operation is active under the guard the
    /// call takes.
    pub(super) fn view(&self) -> CommunityPassViewV1<'_> {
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
    pub(super) fn pass_read(&self, timeline: TimelineId) -> Result<PassReadV1, Error> {
        let frontier = self.agreed_view(timeline).map(|selected| selected.frontier);
        let (state, frontier) = self
            .pass_states
            .get(&timeline)
            .zip(frontier)
            .ok_or(Error::EvidenceUnavailable)?;
        let next_ordinal = state
            .highest_pass_ordinal
            .checked_add(1)
            .ok_or(Error::CapacityExhausted)?;
        self.chain(timeline, state.generation, frontier)
            .and_then(|chain| {
                all3(
                    host_progress(&chain),
                    member_views(&chain),
                    root_horizon(&chain, frontier),
                )
                .and_then(|(progress, members, root_not_after_micros)| {
                    selected_graph(&chain).map(|(heads, graph_counts)| PassReadV1 {
                        generation: state.generation,
                        head: state.head,
                        counters: state.counters,
                        next_ordinal,
                        heads,
                        graph_counts,
                        progress,
                        members,
                        unresolved_pass: self.unresolved_pass(timeline).is_some(),
                        root_not_after_micros,
                    })
                })
            })
    }

    /// The initialization that admitted `generation`, then the Committed
    /// passes of it up to the selected frontier in ordinal order, as the
    /// records the view reads.
    fn chain(
        &self,
        timeline: TimelineId,
        generation: [u8; 16],
        frontier: CommunityPassFrontierV1,
    ) -> Result<Vec<Opened>, Error> {
        let initial = self
            .admitting_initialization(timeline, generation)
            .map(|(committed, key)| (key, committed.records.iter().collect::<Vec<_>>()));
        std::iter::once(initial)
            .chain(
                self.committed_passes(timeline, generation, frontier)
                    .into_iter()
                    .map(Ok),
            )
            .map(|group| group.and_then(|(key, records)| self.open_wanted(key, &records)))
            .collect::<Result<Vec<_>, Error>>()
            .map(|groups| groups.into_iter().flatten().collect())
    }

    pub(super) fn admitting_initialization(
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

    /// The sealed records of each Committed pass of `(T, G)` up to the
    /// frontier, in ordinal order, with the key that sealed them.
    fn committed_passes(
        &self,
        timeline: TimelineId,
        generation: [u8; 16],
        frontier: CommunityPassFrontierV1,
    ) -> Vec<([u8; 16], Vec<&SealedMetadataV1>)> {
        let passes = self
            .pass_commits
            .range((timeline, [0; 16])..=(timeline, [0xff; 16]))
            .filter_map(|(key, commit)| {
                self.pass_records
                    .get(key)
                    .map(|record| record.reserved.reservation.pass_key)
                    .map(|pass| {
                        (
                            pass,
                            (
                                commit.metadata_key,
                                commit.records.iter().map(|(_, sealed)| sealed).collect(),
                            ),
                        )
                    })
            });
        selected_passes(passes, generation, frontier)
    }

    pub(super) fn open_sealed(
        &self,
        key: [u8; 16],
        sealed: &SealedMetadataV1,
    ) -> Result<Opened, Error> {
        schema_of(sealed).and_then(|schema| {
            self.keys
                .get(&key)
                .ok_or(Error::EvidenceUnavailable)
                .and_then(|vault| vault.open(sealed))
                .map(|plaintext| (schema, plaintext))
        })
    }

    /// The records of `sealed` whose schemas the view reads, opened.
    fn open_wanted(
        &self,
        key: [u8; 16],
        sealed: &[&SealedMetadataV1],
    ) -> Result<Vec<Opened>, Error> {
        sealed
            .iter()
            .map(|record| {
                schema_of(record).and_then(|schema| {
                    if WANTED.contains(&schema) {
                        self.open_sealed(key, record).map(Some)
                    } else {
                        Ok(None)
                    }
                })
            })
            .collect::<Result<Vec<_>, Error>>()
            .map(|opened| opened.into_iter().flatten().collect())
    }
}

pub(super) fn schema_of(sealed: &SealedMetadataV1) -> Result<Schema, Error> {
    CommunityMetadataEnvelopeV1::from_canonical_cbor(&sealed.envelope).map(|framed| framed.schema())
}

fn all3<A, B, C>(
    a: Result<A, Error>,
    b: Result<B, Error>,
    c: Result<C, Error>,
) -> Result<(A, B, C), Error> {
    a.and_then(|a| b.and_then(|b| c.map(|c| (a, b, c))))
}

/// The passes of `generation` up to the frontier's, in ordinal order. An
/// Initial frontier has none.
pub(super) fn selected_passes<T>(
    passes: impl IntoIterator<Item = (CommunityPassKeyV1, T)>,
    generation: [u8; 16],
    frontier: CommunityPassFrontierV1,
) -> Vec<T> {
    let CommunityPassFrontierV1::Committed(last) = frontier else {
        return Vec::new();
    };
    let mut kept: Vec<_> = passes
        .into_iter()
        .filter(|(pass, _)| pass.generation() == generation && pass.ordinal() <= last.ordinal())
        .collect();
    kept.sort_by_key(|(pass, _)| pass.ordinal());
    kept.into_iter().map(|(_, value)| value).collect()
}

/// The schemas the view reads.
const WANTED: [Schema; 6] = [
    Schema::Cgi1,
    Schema::Cms1,
    Schema::Cst1,
    Schema::Csh1,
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

/// The selected head's member heads in roster order and the selected root's
/// graph counts.
fn selected_graph(
    chain: &[Opened],
) -> Result<(Vec<CommunityMemberHeadV1>, CommunityGraphCountsV1), Error> {
    last_of(chain, Schema::Csh1)
        .and_then(CommunitySelectedHeadV1::from_canonical_cbor)
        .map(|head| head.as_input().member_heads.iter().collect::<Vec<_>>())
        .and_then(|heads| {
            last_of(chain, Schema::Cgr1)
                .and_then(CommunityGraphRootV1::from_canonical_cbor)
                .map(|root| (heads, root.as_input().graph_counts))
        })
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
                    *fields.member_binding_digest.as_bytes(),
                    fields.last_step_simulation_time,
                )
            })
        })
        .collect::<Result<BTreeMap<_, _>, Error>>();
    progress.and_then(|progress| {
        last_of(chain, Schema::Cgi1)
            .and_then(CommunityInitializationRequestV1::from_canonical_cbor)
            .map(|request| {
                request
                    .as_input()
                    .member_binding_digests
                    .iter()
                    .map(|digest| CommunityPassMemberViewV1 {
                        member_binding_digest: digest,
                        last_step_simulation_time: progress
                            .get(digest.as_bytes())
                            .copied()
                            .flatten(),
                    })
                    .collect()
            })
    })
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
