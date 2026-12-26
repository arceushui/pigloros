use std::{collections::BTreeMap, ops::Bound};

use pos_core::{
    CanonicalBytes, EntityId, Event, EventId, Hash, Reducer, Seq, State, StateRegistry, TimelineId,
};

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

pub const PROJECTION_STATE_DIGEST_DOMAIN_V1: &[u8] = b"PiglorOS.GatewayProjectionState.v1";

pub const PROJECTION_PROVENANCE_DIGEST_DOMAIN_V1: &[u8] = b"PiglorOS.GatewayProjection.v1";

/// The domain of the `provenance.digest` of a cut whose values are withheld.
pub const PROJECTION_WITHHELD_PROVENANCE_DIGEST_DOMAIN_V1: &[u8] =
    b"PiglorOS.GatewayProjectionWithheld.v1";

pub const MAX_PROJECTION_PAGE_ENTRIES_V1: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedEventV1 {
    pub payload: CanonicalBytes,
    pub event_id: EventId,
    pub seq: Seq,
    pub causation_id: Option<EventId>,
}

impl ProjectedEventV1 {
    fn from_projected_event(event: &Event) -> Self {
        Self {
            payload: event.payload.clone(),
            event_id: event.id,
            seq: event.seq,
            causation_id: event.causation_id,
        }
    }

    #[must_use]
    pub fn projection_state_digest_v1(&self) -> Hash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PROJECTION_STATE_DIGEST_DOMAIN_V1);
        hasher.update(&[0]);
        hasher.update(self.payload.as_slice());
        hasher.update(&self.event_id.inner().to_bytes());
        hasher.update(&self.seq.as_u64().to_be_bytes());
        hasher.update(&[u8::from(self.causation_id.is_some())]);
        if let Some(causation) = self.causation_id {
            hasher.update(&causation.inner().to_bytes());
        }
        Hash::from_bytes(*hasher.finalize().as_bytes())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionEntryV1 {
    pub entity_id: EntityId,
    pub state: State,
    pub last_projected: ProjectedEventV1,
    pub state_digest: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionPageV1 {
    pub entries: Vec<ProjectionEntryV1>,
    pub more_remain: bool,
    pub state_root: Hash,
    pub entity_root: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProjectionPageLimitV1(usize);

impl ProjectionPageLimitV1 {
    #[must_use]
    pub const fn from_entry_count_v1(entries: usize) -> Option<Self> {
        if entries == 0 || entries > MAX_PROJECTION_PAGE_ENTRIES_V1 {
            None
        } else {
            Some(Self(entries))
        }
    }

    #[must_use]
    pub const fn projection_page_entries_v1(self) -> usize {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProjectionFoldErrorV1 {
    OutOfTimelineOrder,
}

pub struct ProjectionFoldV1 {
    reducer: Box<dyn Reducer>,
    at_seq: Seq,
    registry: StateRegistry,
    last_projected: BTreeMap<EntityId, ProjectedEventV1>,
    last_seq: Option<Seq>,
}

impl ProjectionFoldV1 {
    #[must_use]
    pub fn for_projection_cut_v1(reducer: Box<dyn Reducer>, at_seq: Seq) -> Self {
        Self {
            reducer,
            at_seq,
            registry: StateRegistry::new(),
            last_projected: BTreeMap::new(),
            last_seq: None,
        }
    }

    /// # Errors
    /// Returns [`ProjectionFoldErrorV1::OutOfTimelineOrder`], folding nothing
    /// of the chunk, when an Event's `seq` does not exceed the previous one,
    /// in this chunk or the chunk before it.
    pub fn fold_projection_chunk_v1(
        &mut self,
        chunk: &[Event],
    ) -> Result<(), ProjectionFoldErrorV1> {
        let mut previous = self.last_seq;
        for event in chunk {
            if previous.is_some_and(|seq| event.seq <= seq) {
                return Err(ProjectionFoldErrorV1::OutOfTimelineOrder);
            }
            previous = Some(event.seq);
        }
        self.last_seq = previous;
        let at_seq = self.at_seq;
        for event in chunk.iter().take_while(|event| event.seq <= at_seq) {
            if self.registry.apply_projected(self.reducer.as_ref(), event) {
                self.last_projected
                    .insert(event.entity, ProjectedEventV1::from_projected_event(event));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn projection_state_root_v1(&self) -> Hash {
        let mut hasher = blake3::Hasher::new();
        for (entity, last) in &self.last_projected {
            hasher.update(&entity.inner().to_bytes());
            hasher.update(last.projection_state_digest_v1().as_bytes());
        }
        Hash::from_bytes(*hasher.finalize().as_bytes())
    }

    /// BLAKE3 of the entity IDs of the cut, in entity order: it covers no value.
    #[must_use]
    pub fn projection_entity_root_v1(&self) -> Hash {
        let mut hasher = blake3::Hasher::new();
        for entity in self.last_projected.keys() {
            hasher.update(&entity.inner().to_bytes());
        }
        Hash::from_bytes(*hasher.finalize().as_bytes())
    }

    #[must_use]
    pub fn projection_page_v1(
        &self,
        after: Option<EntityId>,
        limit: ProjectionPageLimitV1,
    ) -> ProjectionPageV1 {
        let lower = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut remaining = self.last_projected.range((lower, Bound::Unbounded));
        let entries = remaining
            .by_ref()
            .take(limit.projection_page_entries_v1())
            .map(|(entity, last)| ProjectionEntryV1 {
                entity_id: *entity,
                state: self.registry.get_or_default(entity),
                last_projected: last.clone(),
                state_digest: last.projection_state_digest_v1(),
            })
            .collect();
        ProjectionPageV1 {
            entries,
            more_remain: remaining.next().is_some(),
            state_root: self.projection_state_root_v1(),
            entity_root: self.projection_entity_root_v1(),
        }
    }
}

/// # Errors
/// Returns [`ProjectionFoldErrorV1::OutOfTimelineOrder`] when `events` is not
/// in Timeline Order.
pub fn fold_projection_page_v1(
    reducer: Box<dyn Reducer>,
    events: &[Event],
    at_seq: Seq,
    after: Option<EntityId>,
    limit: ProjectionPageLimitV1,
) -> Result<ProjectionPageV1, ProjectionFoldErrorV1> {
    let mut fold = ProjectionFoldV1::for_projection_cut_v1(reducer, at_seq);
    fold.fold_projection_chunk_v1(events)?;
    Ok(fold.projection_page_v1(after, limit))
}

#[must_use]
pub fn projection_provenance_digest_v1(
    timeline_id: TimelineId,
    at_seq: Seq,
    owner: &str,
    state_root: &Hash,
) -> Hash {
    provenance_digest(
        PROJECTION_PROVENANCE_DIGEST_DOMAIN_V1,
        timeline_id,
        at_seq,
        owner,
        state_root,
    )
}

/// The `provenance.digest` of a cut whose values are withheld.
#[must_use]
pub fn projection_withheld_provenance_digest_v1(
    timeline_id: TimelineId,
    at_seq: Seq,
    owner: &str,
    entity_root: &Hash,
) -> Hash {
    provenance_digest(
        PROJECTION_WITHHELD_PROVENANCE_DIGEST_DOMAIN_V1,
        timeline_id,
        at_seq,
        owner,
        entity_root,
    )
}

/// BLAKE3 under `domain` of the provenance of one cut and its `root`.
fn provenance_digest(
    domain: &[u8],
    timeline_id: TimelineId,
    at_seq: Seq,
    owner: &str,
    root: &Hash,
) -> Hash {
    let mut cbor = Vec::new();
    push_projection_cbor_head(&mut cbor, 4, 5);
    push_projection_cbor_text(&mut cbor, "host-derived");
    push_projection_cbor_text(&mut cbor, &timeline_id.to_string());
    push_projection_cbor_head(&mut cbor, 0, at_seq.as_u64());
    push_projection_cbor_text(&mut cbor, owner);
    push_projection_cbor_head(&mut cbor, 2, 32);
    cbor.extend_from_slice(root.as_bytes());
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0]);
    hasher.update(&cbor);
    Hash::from_bytes(*hasher.finalize().as_bytes())
}

fn push_projection_cbor_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let initial = major << 5;
    if let Ok(small @ 0..=23) = u8::try_from(value) {
        out.push(initial + small);
    } else if let Ok(byte) = u8::try_from(value) {
        out.extend([initial + 24, byte]);
    } else if let Ok(short) = u16::try_from(value) {
        out.push(initial + 25);
        out.extend(short.to_be_bytes());
    } else if let Ok(word) = u32::try_from(value) {
        out.push(initial + 26);
        out.extend(word.to_be_bytes());
    } else {
        out.push(initial + 27);
        out.extend(value.to_be_bytes());
    }
}

fn push_projection_cbor_text(out: &mut Vec<u8>, text: &str) {
    push_projection_cbor_head(out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}
