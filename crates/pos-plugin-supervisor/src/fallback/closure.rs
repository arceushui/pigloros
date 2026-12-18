use std::collections::BTreeMap;

use pos_core::{
    Event, EventId, FallbackActivatedInputV1, FallbackActivatedPayloadV1, ImplementationKeyV1, Seq,
    COMPOSITION_FALLBACK_ACTIVATED_EVENT_TYPE_V1,
};
use pos_runtime::community_plugin_host::{cbor, PLUGIN_RELEASE_ACTIVATED_EVENT_TYPE_V1};

use super::FallbackRestartSlotV1;

const DIGEST_HEAD: [u8; 2] = [0x58, 0x20];
const DIGEST_LEN: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FallbackTenureEvidenceV1 {
    Base,
    Activation { event_id: EventId, seq: Seq },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FallbackTenureV1 {
    pub ordinal: u64,
    pub implementation: ImplementationKeyV1,
    pub evidence: FallbackTenureEvidenceV1,
}

impl FallbackTenureV1 {
    #[must_use]
    pub const fn opened_at(&self) -> Seq {
        match self.evidence {
            FallbackTenureEvidenceV1::Base => Seq::ZERO,
            FallbackTenureEvidenceV1::Activation { seq, .. } => seq,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum FallbackClosureErrorV1 {
    #[error("an activation Event does not decode")]
    UndecodableActivation,
    #[error("an activation does not close its entry's current tenure")]
    Discontinuous,
    #[error("an activation names an entry key outside the recipe")]
    UnknownEntry,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FallbackTenuresV1 {
    entries: BTreeMap<String, Vec<FallbackTenureV1>>,
}

impl FallbackTenuresV1 {
    #[must_use]
    pub fn tenures(&self, entry_key: &str) -> &[FallbackTenureV1] {
        let tenures = self.entries.get(entry_key);
        tenures.map(Vec::as_slice).unwrap_or_default()
    }

    #[must_use]
    pub fn tenure_at(&self, entry_key: &str, position: Seq) -> Option<&FallbackTenureV1> {
        self.tenures(entry_key)
            .iter()
            .rev()
            .find(|tenure| tenure.opened_at() <= position)
    }

    #[must_use]
    pub fn effective(&self, entry_key: &str) -> Option<&ImplementationKeyV1> {
        let latest = self.tenures(entry_key).last();
        latest.map(|tenure| &tenure.implementation)
    }

    #[must_use]
    pub fn admitted_release_v1<'e>(
        &self,
        entry_key: &str,
        trust_scope: &str,
        admissions: &'e [Event],
    ) -> Option<&'e Event> {
        let base = self.tenures(entry_key).first();
        base.and_then(|base| {
            let key = &base.implementation;
            admissions
                .iter()
                .find(|event| admits(event, trust_scope, key))
        })
    }

    #[must_use]
    pub(super) fn restart_slot(&self, slot: &FallbackRestartSlotV1) -> FallbackRestartSlotV1 {
        let base = slot.base.implementation();
        let effective = self.effective(&slot.entry_key).unwrap_or(base);
        FallbackRestartSlotV1 {
            entry_key: slot.entry_key.clone(),
            base: slot.base.with_implementation(effective.clone()),
        }
    }

    fn folded(mut self, scope: &str, event: &Event) -> Result<Self, FallbackClosureErrorV1> {
        let payload = FallbackActivatedPayloadV1::from_canonical_cbor(event.payload.as_slice());
        let undecodable = Err(FallbackClosureErrorV1::UndecodableActivation);
        let payload = payload.or(undecodable)?;
        let input = payload.as_input();
        if input.scope != scope {
            return Ok(self);
        }
        let unknown = FallbackClosureErrorV1::UnknownEntry;
        let tenures = self.entries.get_mut(&input.entry_key).ok_or(unknown)?;
        let opened = open_tenure(tenures, input, event);
        opened.map(|()| self)
    }
}

/// # Errors
/// Returns [`FallbackClosureErrorV1::UndecodableActivation`],
/// [`FallbackClosureErrorV1::UnknownEntry`], or [`FallbackClosureErrorV1::Discontinuous`].
pub fn fallback_tenures_v1(
    scope: &str,
    slots: &[FallbackRestartSlotV1],
    events: &[Event],
) -> Result<FallbackTenuresV1, FallbackClosureErrorV1> {
    let entries = slots.iter().map(base_entry).collect();
    let tenures = FallbackTenuresV1 { entries };
    let fold = |tenures: FallbackTenuresV1, event| tenures.folded(scope, event);
    activation_events(events).try_fold(tenures, fold)
}

pub(super) fn activation_events(events: &[Event]) -> impl Iterator<Item = &Event> {
    let activated = COMPOSITION_FALLBACK_ACTIVATED_EVENT_TYPE_V1;
    events
        .iter()
        .filter(move |event| event.event_type.as_str() == activated)
}

fn base_entry(slot: &FallbackRestartSlotV1) -> (String, Vec<FallbackTenureV1>) {
    let tenure = FallbackTenureV1 {
        ordinal: 0,
        implementation: slot.base.implementation().clone(),
        evidence: FallbackTenureEvidenceV1::Base,
    };
    (slot.entry_key.clone(), vec![tenure])
}

fn open_tenure(
    tenures: &mut Vec<FallbackTenureV1>,
    input: &FallbackActivatedInputV1,
    event: &Event,
) -> Result<(), FallbackClosureErrorV1> {
    let current = tenures.last().filter(|current| closes(current, input));
    let ordinal = current.and_then(|current| current.ordinal.checked_add(1));
    let ordinal = ordinal.ok_or(FallbackClosureErrorV1::Discontinuous)?;
    let evidence = FallbackTenureEvidenceV1::Activation {
        event_id: event.id,
        seq: event.seq,
    };
    tenures.push(FallbackTenureV1 {
        ordinal,
        implementation: input.to.clone(),
        evidence,
    });
    Ok(())
}

fn closes(current: &FallbackTenureV1, input: &FallbackActivatedInputV1) -> bool {
    current.ordinal == input.closing_tenure_ordinal && current.implementation == input.from
}

fn admits(event: &Event, trust_scope: &str, key: &ImplementationKeyV1) -> bool {
    let activation = event.event_type.as_str() == PLUGIN_RELEASE_ACTIVATED_EVENT_TYPE_V1;
    activation && names_release(event.payload.as_slice(), trust_scope, key)
}

fn names_release(payload: &[u8], trust_scope: &str, key: &ImplementationKeyV1) -> bool {
    let mut head = Vec::new();
    cbor::array(&mut head, 4);
    cbor::text(&mut head, trust_scope);
    cbor::text(&mut head, key.plugin_id());
    let mut tail = Vec::new();
    cbor::bytes(&mut tail, key.release_digest().as_bytes());
    let pmf1 = payload.strip_prefix(head.as_slice());
    let pmf1 = pmf1.and_then(|rest| rest.strip_suffix(tail.as_slice()));
    let pmf1 = pmf1.and_then(|item| item.strip_prefix(&DIGEST_HEAD));
    pmf1.is_some_and(|digest| digest.len() == DIGEST_LEN)
}
