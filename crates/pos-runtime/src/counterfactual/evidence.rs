//! The read of one committed Fork generation for Preview Evidence.
//!
//! [`ForkEvidenceReadV1`] reads one bounded page per step, so no single store
//! command holds the whole Fork: the suffix Events first, then the
//! generation's dependency nodes. Before a page of nodes is taken in, the
//! inherited-prefix nodes it names and the Events they stand for are read.
//!
//! The output nodes of a Tick are one Event each in draft order, so the n-th
//! output node of the generation is the n-th non-checkpoint Event of the
//! suffix. The node digest is recomputed from that Event and must be the
//! recorded one; any disagreement is [`CounterfactualEvidenceErrorV1::Mismatch`],
//! never a guess. An Event the public may not read is checked the same way, but
//! it gives no reaction and no later reaction names or counts it. A prefix node
//! is withheld likewise unless it stands for an Event the public may read.

use std::{
    borrow::Cow,
    cell::Cell,
    collections::{btree_map::Entry, BTreeMap, BTreeSet, HashMap, HashSet},
};

use pos_conformance::counterfactual::{
    plan::{CounterfactualPlanContractErrorV1, CounterfactualPlanV1},
    InterventionV1,
};
use pos_core::{
    factual_artifact_digest, factual_node_schema_ids, factual_output_content_digest, CoreError,
    CounterfactualDependencyReadPortV1, CounterfactualStoreErrorV1, CounterfactualStorePortV1,
    DependencyNodeCoordinateV1, DependencyNodeRecordV1, DependencyPageCursorV1,
    DependencyPageRequestV1, DependencyPageV1, DependencyReadScopeV1, EntityId, Event, EventId,
    FactualNodeKeyV1, FactualPrefixReadPortV1, ForkGenerationV1, Hash, Kind,
    RecordedDependencyClassV1, Seq, TimelineId, MAX_DEPENDENCY_PAGE_ROWS_V1,
};

use super::carry::next_page;
use super::coordinator::DeliveredInterventionV1;
use super::declared_observation::declared_observation_digest_v1;
use super::host_ports::{CounterfactualEventReadPortV1, CounterfactualInterventionValueReadPortV1};
use super::intervention_value::intervention_value_micro_from_cbor_v1;
use super::suffix::{
    committed_draft, committed_invalidation, read_event_page, CounterfactualSuffixErrorV1,
    PAGE_BOUNDS, PAGE_EVENTS,
};
use super::window::publicly_visible;
use super::COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1;
use crate::registry::PluginRegistry;

/// The most inputs one reaction lists: the last ones in order.
const MAX_EVIDENCE_REACTION_INPUTS_V1: usize = 16;

/// The most delivered Interventions one knowledge entry lists: the last ones.
const MAX_EVIDENCE_KNOWLEDGE_CHANGES_V1: usize = 8;

/// The most inputs one Fork may declare for its evidence to be read.
///
/// It covers a Fork of 1,280 Ticks with 1,024 Interventions on one society
/// area, about 2.96 million inputs.
pub const MAX_EVIDENCE_DECLARED_INPUTS_V1: usize = 3_000_000;

/// Why the evidence of one Fork generation could not be read.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CounterfactualEvidenceErrorV1 {
    /// The CFP1 plan is invalid.
    #[error("counterfactual plan is invalid")]
    Plan(#[source] CounterfactualPlanContractErrorV1),
    /// The generation has no committed receipt.
    #[error("counterfactual generation has no committed receipt")]
    NotCommitted,
    /// The store refused a read, or the generation is not the Fork's current
    /// one, or it does not belong to the plan.
    #[error("counterfactual generation could not be read")]
    Read(#[from] CounterfactualSuffixErrorV1),
    /// The stored Events and dependency nodes disagree.
    #[error("counterfactual evidence does not match the committed generation")]
    Mismatch,
    /// The Fork declares more inputs than the read limit.
    #[error("counterfactual Fork declares more inputs than the read limit")]
    DeclaredInputLimit,
    /// The host holds no valid value of an Intervention.
    #[error("counterfactual Intervention value could not be read")]
    InterventionValue,
    /// The read has not finished, or one of its steps failed.
    #[error("counterfactual evidence read is not complete")]
    Incomplete,
    /// The store refused a chunk read because the Fork's content is erased.
    #[error("counterfactual Fork content is erased")]
    Erased,
}

/// How a refused chunk read is reported: erased, retryable or corrupt.
///
/// A store failure carries only its text, so it is not told from damage and
/// reads as damage, like a payload over the chunk's byte limit.
const fn read_failure(error: &CoreError) -> CounterfactualEvidenceErrorV1 {
    let refused = match error {
        CoreError::ErasureAccessFrozen => return CounterfactualEvidenceErrorV1::Erased,
        CoreError::StoreBusy
        | CoreError::ReadTimeTooLarge { .. }
        | CoreError::ModeBindingStale
        | CoreError::ErasureContainmentUnavailable
        | CoreError::ConsentAuthority(_) => CounterfactualStoreErrorV1::StorageFailure,
        _ => CounterfactualStoreErrorV1::CorruptState,
    };
    CounterfactualEvidenceErrorV1::Read(CounterfactualSuffixErrorV1::Store(refused))
}

/// Read one page of the Fork's Events, keeping why the store refused it.
fn read_chunk<P: ?Sized + CounterfactualEventReadPortV1>(
    ports: &P,
    fork: TimelineId,
    from: u64,
    to: u64,
) -> Result<Vec<Event>, CounterfactualEvidenceErrorV1> {
    let refused = Cell::new(None);
    read_event_page(
        |range| {
            let page = ports.read_bounded(fork, range, PAGE_BOUNDS);
            refused.set(page.as_ref().err().map(read_failure));
            page
        },
        from,
        to,
    )
    .map_err(|error| refused.take().unwrap_or_else(|| error.into()))
}

/// One Intervention, as the change it assigns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceChangeV1 {
    /// The Tick from which the assignment is effective.
    pub effective_tick: u64,
    /// The ordinal within the effective Tick.
    pub ordinal: u32,
    /// The Entity ID of the intervened target.
    pub entity_id: String,
    /// The assigned field.
    pub field: String,
    /// The assigned value in millionths.
    pub value_micro: i64,
}

/// One direct dependency input of a reaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvidenceInputV1 {
    /// An earlier reaction of the same Fork.
    Event {
        /// The Fork Timeline `Seq` of its Event.
        seq: Seq,
    },
    /// An Intervention of the plan.
    Intervention {
        /// What it assigns.
        change: EvidenceChangeV1,
        /// The rationale recorded with it.
        rationale: String,
    },
    /// Any other recorded node.
    Other {
        /// The dependency class of the node.
        class: RecordedDependencyClassV1,
    },
}

/// One recomputed Event of the Fork with what it was recorded as derived from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceReactionV1 {
    /// The Fork Timeline `Seq` of the Event.
    pub seq: Seq,
    /// The Tick that recorded it.
    pub tick: u64,
    /// The Event ID.
    pub event_id: EventId,
    /// The Entity of the Event.
    pub entity_id: EntityId,
    /// The Event type.
    pub event_type: Kind,
    /// How many inputs the node declares, the Driver's step node and what is
    /// withheld from the public excluded.
    pub inputs_total: usize,
    /// The last 16 of those inputs: other nodes by class, then Interventions
    /// in plan order, then reactions by `Seq`.
    pub inputs: Vec<EvidenceInputV1>,
}

/// What one Plugin's Driver could read and write in the Fork.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceKnowledgeV1 {
    /// The Plugin name.
    pub plugin_id: String,
    /// The Event types the Plugin owns, sorted.
    pub writes: Vec<Kind>,
    /// The Event types the Driver subscribes to, sorted.
    pub reads: Vec<Kind>,
    /// The first readable Event of the Ticks before the last committed one.
    pub from_seq: Option<Seq>,
    /// The last readable Event of the Ticks before the last committed one.
    pub through_seq: Option<Seq>,
    /// How many Interventions the Driver was delivered.
    pub changes_total: usize,
    /// The last 8 of them, in plan order.
    pub changes: Vec<EvidenceChangeV1>,
}

/// The evidence of one Fork generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForkEvidenceV1 {
    /// Every reaction of the Fork that the public may read, in `Seq` order.
    pub reactions: Vec<EvidenceReactionV1>,
    /// One entry per Plugin Driver in registration order, or `None` when the
    /// registry or the Plugin composition is not the one the generation ran.
    pub knowledge: Option<Vec<EvidenceKnowledgeV1>>,
}

/// What the host holds besides the store.
#[derive(Clone, Copy)]
pub struct ForkEvidenceHostV1<'a> {
    /// The registry of the installed Plugins.
    pub registry: &'a PluginRegistry,
    /// The digest of the host's Plugin composition, as at admission.
    pub plugin_composition_digest: [u8; 32],
    /// The Intervention values.
    pub values: &'a dyn CounterfactualInterventionValueReadPortV1,
}

/// One non-checkpoint Event of the suffix.
struct EventRowV1 {
    seq: Seq,
    tick: u64,
    event_id: EventId,
    entity_id: EntityId,
    event_type: Kind,
    content: Hash,
    visible: bool,
}

/// What a node of the generation or of the prefix is to a later input.
#[derive(Clone, Copy)]
enum NodeV1 {
    Output(Seq),
    /// A node that no reaction may name or count.
    Withheld,
    Other(RecordedDependencyClassV1),
}

/// An input of an output node, ordered as a reaction lists them.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum InputRefV1 {
    Other(RecordedDependencyClassV1),
    Change(usize),
    Event(Seq),
}

/// One output node matched to its Event.
struct OutputV1 {
    total: usize,
    kept: Vec<InputRefV1>,
}

/// A node page that waits for the inherited-prefix nodes it names.
struct PendingPageV1 {
    page: DependencyPageV1<DependencyNodeRecordV1>,
    /// The named digests still to be looked up.
    digests: BTreeSet<Hash>,
    /// The Events still to be read, each with the prefix node it stands for.
    events: BTreeMap<Seq, (Hash, RecordedDependencyClassV1)>,
}

/// What the next step reads.
enum PhaseV1 {
    Events,
    Nodes(Option<DependencyPageCursorV1>),
    Named(PendingPageV1),
    Done,
    Failed,
}

/// The paged read of one committed Fork generation.
pub struct ForkEvidenceReadV1<'a> {
    plan: Cow<'a, CounterfactualPlanV1>,
    generation: ForkGenerationV1,
    first_tick: u64,
    first_head: Seq,
    head: u64,
    declared_observation: Hash,
    declared_input_limit: usize,
    declared_inputs: usize,
    roots: HashMap<Hash, usize>,
    next_seq: u64,
    checkpoints: u64,
    events: Vec<EventRowV1>,
    nodes: HashMap<Hash, NodeV1>,
    step_node: Option<DependencyNodeCoordinateV1>,
    outputs: Vec<OutputV1>,
    phase: PhaseV1,
}

impl<'a> ForkEvidenceReadV1<'a> {
    /// Check that `generation` is the Fork's current one and belongs to
    /// `plan`; no Event or node is read yet.
    ///
    /// A generation that declares more than `declared_input_limit` inputs is
    /// refused by a later step.
    ///
    /// # Errors
    /// Returns `Plan`, `NotCommitted`, or `Read` for a refused store read, a
    /// generation that is not current, or a plan other than the generation's.
    pub fn begin<P: ?Sized + CounterfactualStorePortV1>(
        ports: &P,
        plan: &'a CounterfactualPlanV1,
        generation: ForkGenerationV1,
        declared_input_limit: usize,
    ) -> Result<Self, CounterfactualEvidenceErrorV1> {
        Self::start(ports, Cow::Borrowed(plan), generation, declared_input_limit)
    }

    fn start<P: ?Sized + CounterfactualStorePortV1>(
        ports: &P,
        plan: Cow<'a, CounterfactualPlanV1>,
        generation: ForkGenerationV1,
        declared_input_limit: usize,
    ) -> Result<Self, CounterfactualEvidenceErrorV1> {
        plan.validate()
            .map_err(CounterfactualEvidenceErrorV1::Plan)?;
        let receipt = ports
            .committed_generation_receipt(generation)
            .map_err(CounterfactualSuffixErrorV1::Store)?
            .ok_or(CounterfactualEvidenceErrorV1::NotCommitted)?;
        let (basis, invalidation) = committed_invalidation(ports, &receipt, plan.plan_digest)?;
        let roots = plan
            .interventions
            .iter()
            .enumerate()
            .filter_map(|(index, intervention)| {
                let digest = intervention.digest().ok();
                digest.map(|digest| (Hash::from_bytes(digest), index))
            })
            .collect();
        Ok(Self {
            plan,
            generation,
            first_tick: receipt.first_tick(),
            first_head: receipt.first_tick_head(),
            head: basis.fork_logical_head.as_u64(),
            declared_observation: receipt.declared_observation_digest(),
            declared_input_limit,
            declared_inputs: 0,
            roots,
            next_seq: invalidation.commit_seq.saturating_add(1),
            checkpoints: 0,
            events: Vec::new(),
            nodes: HashMap::new(),
            step_node: None,
            outputs: Vec::new(),
            phase: PhaseV1::Events,
        })
    }

    /// Make one bounded store read; `true` once nothing is left to read.
    ///
    /// # Errors
    /// Returns `Read`, `Mismatch`, `DeclaredInputLimit`, or `Erased`; after
    /// any of them the reader only returns `Incomplete`.
    pub fn step<P>(&mut self, ports: &P) -> Result<bool, CounterfactualEvidenceErrorV1>
    where
        P: ?Sized
            + CounterfactualEventReadPortV1
            + CounterfactualDependencyReadPortV1
            + FactualPrefixReadPortV1,
    {
        self.phase = match std::mem::replace(&mut self.phase, PhaseV1::Failed) {
            PhaseV1::Events => self.read_events(ports)?,
            PhaseV1::Nodes(after) => self.read_nodes(ports, after)?,
            PhaseV1::Named(pending) => self.read_named(ports, pending)?,
            PhaseV1::Done => PhaseV1::Done,
            PhaseV1::Failed => return Err(CounterfactualEvidenceErrorV1::Incomplete),
        };
        Ok(matches!(self.phase, PhaseV1::Done))
    }

    /// Assemble the evidence after [`Self::step`] returned `true`.
    ///
    /// # Errors
    /// Returns `Incomplete` before the last step, or `InterventionValue` for a
    /// value the host cannot give.
    pub fn finish(
        self,
        host: &ForkEvidenceHostV1<'_>,
    ) -> Result<ForkEvidenceV1, CounterfactualEvidenceErrorV1> {
        if !matches!(self.phase, PhaseV1::Done) {
            return Err(CounterfactualEvidenceErrorV1::Incomplete);
        }
        let mut changes = ChangesV1 {
            interventions: &self.plan.interventions,
            values: host.values,
            decoded: BTreeMap::new(),
        };
        let reactions = self
            .outputs
            .iter()
            .zip(&self.events)
            .filter(|(_, event)| event.visible)
            .map(|(output, event)| self.reaction(output, event, &mut changes))
            .collect::<Result<_, _>>()?;
        let knowledge = self
            .ran_as_admitted(host)
            .then(|| self.knowledge(host.registry, &mut changes))
            .transpose()?;
        Ok(ForkEvidenceV1 {
            reactions,
            knowledge,
        })
    }

    /// [`Self::step`] for the Events only; `true` once every Event of the
    /// Fork has been read. No dependency node is read.
    ///
    /// # Errors
    /// Returns `Read`, `Mismatch`, or `Erased`; after any of them the reader
    /// only returns `Incomplete`.
    pub fn step_events<P: ?Sized + CounterfactualEventReadPortV1>(
        &mut self,
        ports: &P,
    ) -> Result<bool, CounterfactualEvidenceErrorV1> {
        self.phase = match std::mem::replace(&mut self.phase, PhaseV1::Failed) {
            PhaseV1::Events => self.read_events(ports)?,
            PhaseV1::Failed => return Err(CounterfactualEvidenceErrorV1::Incomplete),
            past => past,
        };
        Ok(!matches!(self.phase, PhaseV1::Events))
    }

    /// The `Seq` of every Event read so far that is a reaction of the Fork, in
    /// order.
    pub fn reaction_seqs(&self) -> impl Iterator<Item = Seq> + '_ {
        self.events
            .iter()
            .filter(|event| event.visible)
            .map(|event| event.seq)
    }

    /// The knowledge [`Self::finish`] reports, for a reader that read only the
    /// Events.
    ///
    /// # Errors
    /// Returns `Incomplete` before [`Self::step_events`] returned `true` or
    /// after a failed step, or `InterventionValue` for a value the host cannot
    /// give.
    pub fn finish_knowledge(
        self,
        host: &ForkEvidenceHostV1<'_>,
    ) -> Result<Option<Vec<EvidenceKnowledgeV1>>, CounterfactualEvidenceErrorV1> {
        if matches!(self.phase, PhaseV1::Events | PhaseV1::Failed) {
            return Err(CounterfactualEvidenceErrorV1::Incomplete);
        }
        let mut changes = ChangesV1 {
            interventions: &self.plan.interventions,
            values: host.values,
            decoded: BTreeMap::new(),
        };
        self.ran_as_admitted(host)
            .then(|| self.knowledge(host.registry, &mut changes))
            .transpose()
    }

    /// The last Tick the generation committed.
    const fn last_tick(&self) -> u64 {
        self.first_tick.saturating_add(self.checkpoints)
    }

    fn read_events<P: ?Sized + CounterfactualEventReadPortV1>(
        &mut self,
        ports: &P,
    ) -> Result<PhaseV1, CounterfactualEvidenceErrorV1> {
        let fork = self.generation.fork;
        let from = self.next_seq;
        let to = page_end(from, self.head);
        let page = read_chunk(ports, fork, from, to)?;
        // A step always moves on, so no read is ever repeated.
        self.next_seq = from.saturating_add(page.len().max(1) as u64);
        for event in page {
            self.absorb_event(event);
        }
        if (self.next_seq..=self.head).is_empty() {
            self.after_events()
        } else {
            Ok(PhaseV1::Events)
        }
    }

    /// Require every Event to belong to a committed Tick: the first Tick, or
    /// one that its checkpoint ends.
    fn after_events(&self) -> Result<PhaseV1, CounterfactualEvidenceErrorV1> {
        let last_tick = self.last_tick();
        if self
            .events
            .last()
            .is_some_and(|event| event.tick > last_tick)
        {
            Err(CounterfactualEvidenceErrorV1::Mismatch)
        } else {
            Ok(PhaseV1::Nodes(None))
        }
    }

    /// Keep `event`, or count the Tick that its checkpoint ends.
    fn absorb_event(&mut self, event: Event) {
        let later = u64::from(event.seq > self.first_head);
        let tick = self.last_tick().saturating_add(later);
        if event.event_type.as_str() == COUNTERFACTUAL_CHECKPOINT_EVENT_TYPE_V1 {
            self.checkpoints = self.checkpoints.saturating_add(1);
            return;
        }
        let visible = publicly_visible(&event);
        let (seq, event_id) = (event.seq, event.id);
        let draft = committed_draft(event);
        let content = factual_output_content_digest(&draft);
        self.events.push(EventRowV1 {
            seq,
            tick,
            event_id,
            entity_id: draft.entity,
            event_type: draft.event_type,
            content,
            visible,
        });
    }

    fn read_nodes<P: ?Sized + CounterfactualDependencyReadPortV1>(
        &mut self,
        ports: &P,
        after: Option<DependencyPageCursorV1>,
    ) -> Result<PhaseV1, CounterfactualEvidenceErrorV1> {
        let scope = DependencyReadScopeV1::ForkGeneration(self.generation);
        let mut read = |request: &DependencyPageRequestV1| ports.read_dependency_nodes(request);
        let page = next_page(scope, after, MAX_DEPENDENCY_PAGE_ROWS_V1, &mut read)
            .map_err(CounterfactualSuffixErrorV1::Store)?;
        self.declare_inputs(page.items())?;
        let digests = self.named_outside(page.items());
        self.resolve_or_absorb(PendingPageV1 {
            page,
            digests,
            events: BTreeMap::new(),
        })
    }

    /// Count the inputs `nodes` declare against the read limit.
    fn declare_inputs(
        &mut self,
        nodes: &[DependencyNodeRecordV1],
    ) -> Result<(), CounterfactualEvidenceErrorV1> {
        self.declared_inputs = nodes.iter().fold(self.declared_inputs, |sum, node| {
            sum.saturating_add(node.input_digests().len())
        });
        if self.declared_inputs > self.declared_input_limit {
            Err(CounterfactualEvidenceErrorV1::DeclaredInputLimit)
        } else {
            Ok(())
        }
    }

    /// The inputs of the output nodes of a page that name neither an
    /// Intervention nor a node of this or an earlier page.
    fn named_outside(&self, nodes: &[DependencyNodeRecordV1]) -> BTreeSet<Hash> {
        let of_page: HashSet<Hash> = nodes
            .iter()
            .map(|node| node.coordinate().artifact_digest())
            .collect();
        nodes
            .iter()
            .filter(|node| is_output(node.coordinate()))
            .flat_map(DependencyNodeRecordV1::input_digests)
            .copied()
            .filter(|input| {
                !self.nodes.contains_key(input)
                    && !self.roots.contains_key(input)
                    && !of_page.contains(input)
            })
            .collect()
    }

    /// Take the page in once nothing it names is left to read.
    fn resolve_or_absorb(
        &mut self,
        pending: PendingPageV1,
    ) -> Result<PhaseV1, CounterfactualEvidenceErrorV1> {
        if !pending.digests.is_empty() || !pending.events.is_empty() {
            return Ok(PhaseV1::Named(pending));
        }
        pending
            .page
            .items()
            .iter()
            .try_for_each(|node| self.absorb_node(node))?;
        pending.page.next().map_or_else(
            || self.all_events_matched(),
            |cursor| Ok(PhaseV1::Nodes(Some(cursor.clone()))),
        )
    }

    /// Read one batch of what a page still names: the digests first, then the
    /// Events.
    fn read_named<P>(
        &mut self,
        ports: &P,
        mut pending: PendingPageV1,
    ) -> Result<PhaseV1, CounterfactualEvidenceErrorV1>
    where
        P: ?Sized + CounterfactualEventReadPortV1 + FactualPrefixReadPortV1,
    {
        let digests: Vec<Hash> = std::iter::from_fn(|| pending.digests.pop_first())
            .take(MAX_DEPENDENCY_PAGE_ROWS_V1)
            .collect();
        if digests.is_empty() {
            self.read_named_events(ports, pending)
        } else {
            self.look_up_named(ports, pending, digests)
        }
    }

    /// Look up `digests` among the inherited-prefix nodes. A node that stands
    /// for no Event cannot be shown to be readable, so it is withheld.
    fn look_up_named<P: ?Sized + FactualPrefixReadPortV1>(
        &mut self,
        ports: &P,
        mut pending: PendingPageV1,
        digests: Vec<Hash>,
    ) -> Result<PhaseV1, CounterfactualEvidenceErrorV1> {
        let found = ports
            .nodes_by_digest(self.generation.fork, &digests)
            .map_err(|error| read_failure(&error))?;
        for (digest, bound) in digests.into_iter().zip(found) {
            match bound {
                Some((node, Some(seq))) => {
                    pending.events.insert(seq, (digest, node.class()));
                }
                Some((_, None)) => {
                    self.nodes.insert(digest, NodeV1::Withheld);
                }
                None => {}
            }
        }
        self.resolve_or_absorb(pending)
    }

    /// Read one page of the Events that named prefix nodes stand for, and
    /// withhold the nodes of those the public may not read.
    fn read_named_events<P: ?Sized + CounterfactualEventReadPortV1>(
        &mut self,
        ports: &P,
        mut pending: PendingPageV1,
    ) -> Result<PhaseV1, CounterfactualEvidenceErrorV1> {
        let fork = self.generation.fork;
        let first = pending.events.keys().next().copied();
        let from = first.map_or(0, Seq::as_u64);
        let last = pending.events.keys().next_back().copied();
        let last = last.map_or(0, Seq::as_u64);
        let page = read_chunk(ports, fork, from, page_end(from, last))?;
        // At least the first pending `Seq` is done with, whatever was read.
        let next = Seq::from_u64(from.saturating_add(page.len().max(1) as u64));
        let later = pending.events.split_off(&next);
        for event in page {
            if let Some((digest, class)) = pending.events.remove(&event.seq) {
                let node = if publicly_visible(&event) {
                    NodeV1::Other(class)
                } else {
                    NodeV1::Withheld
                };
                self.nodes.insert(digest, node);
            }
        }
        pending.events = later;
        self.resolve_or_absorb(pending)
    }

    /// Require an output node for every Event.
    const fn all_events_matched(&self) -> Result<PhaseV1, CounterfactualEvidenceErrorV1> {
        if self.outputs.len() == self.events.len() {
            Ok(PhaseV1::Done)
        } else {
            Err(CounterfactualEvidenceErrorV1::Mismatch)
        }
    }

    fn absorb_node(
        &mut self,
        node: &DependencyNodeRecordV1,
    ) -> Result<(), CounterfactualEvidenceErrorV1> {
        let coordinate = node.coordinate();
        if is_output(coordinate) {
            return self.absorb_output(node);
        }
        let digest = coordinate.artifact_digest();
        if coordinate.scheduler_position() != 0 {
            self.step_node = Some(coordinate.clone());
        }
        self.nodes.insert(digest, NodeV1::Other(node.class()));
        Ok(())
    }

    /// Match an output node to the next Event and keep its last inputs.
    fn absorb_output(
        &mut self,
        node: &DependencyNodeRecordV1,
    ) -> Result<(), CounterfactualEvidenceErrorV1> {
        let coordinate = node.coordinate();
        let digest = coordinate.artifact_digest();
        let (seq, visible, matched) = self
            .events
            .get(self.outputs.len())
            .map(|event| {
                let matched = self.node_digest_of(coordinate, event);
                (event.seq, event.visible, matched)
            })
            .ok_or(CounterfactualEvidenceErrorV1::Mismatch)?;
        let owner = (
            coordinate.tick(),
            coordinate.scheduler_position(),
            coordinate.owner_id(),
        );
        let step = self
            .step_node
            .as_ref()
            .filter(|step| (step.tick(), step.scheduler_position(), step.owner_id()) == owner)
            .map(DependencyNodeCoordinateV1::artifact_digest)
            .filter(|step| matched == Some(digest) && node.input_digests().contains(step))
            .ok_or(CounterfactualEvidenceErrorV1::Mismatch)?;
        let mut kept = Vec::new();
        let mut total: usize = 0;
        let declared = node.input_digests().iter().filter(|input| **input != step);
        for input in declared {
            if let Some(input) = self.input_ref(*input)? {
                total = total.saturating_add(1);
                keep_last(&mut kept, input);
            }
        }
        self.outputs.push(OutputV1 { total, kept });
        let output = if visible {
            NodeV1::Output(seq)
        } else {
            NodeV1::Withheld
        };
        self.nodes.insert(digest, output);
        Ok(())
    }

    /// The digest the output node of `event` at `coordinate` must have, or
    /// `None` when the coordinate names another schema.
    fn node_digest_of(
        &self,
        coordinate: &DependencyNodeCoordinateV1,
        event: &EventRowV1,
    ) -> Option<Hash> {
        let schema_id = coordinate.schema_id();
        let key = FactualNodeKeyV1 {
            tick: event.tick,
            scheduler_position: coordinate.scheduler_position(),
            owner: coordinate.owner_id(),
            output_ordinal: coordinate.output_ordinal(),
            schema_id,
        };
        factual_node_schema_ids(event.event_type.as_str())
            .any(|known| known == schema_id)
            .then(|| factual_artifact_digest(self.generation.fork, key, event.content))
    }

    /// How a reaction names `input`, or `None` when it must not.
    fn input_ref(&self, input: Hash) -> Result<Option<InputRefV1>, CounterfactualEvidenceErrorV1> {
        if let Some(index) = self.roots.get(&input) {
            return Ok(Some(InputRefV1::Change(*index)));
        }
        self.nodes
            .get(&input)
            .map(|node| match node {
                NodeV1::Output(seq) => Some(InputRefV1::Event(*seq)),
                NodeV1::Withheld => None,
                NodeV1::Other(class) => Some(InputRefV1::Other(*class)),
            })
            .ok_or(CounterfactualEvidenceErrorV1::Mismatch)
    }

    fn reaction(
        &self,
        output: &OutputV1,
        event: &EventRowV1,
        changes: &mut ChangesV1<'_>,
    ) -> Result<EvidenceReactionV1, CounterfactualEvidenceErrorV1> {
        let inputs = output
            .kept
            .iter()
            .map(|input| self.input(*input, changes))
            .collect::<Result<_, _>>()?;
        Ok(EvidenceReactionV1 {
            seq: event.seq,
            tick: event.tick,
            event_id: event.event_id,
            entity_id: event.entity_id,
            event_type: event.event_type.clone(),
            inputs_total: output.total,
            inputs,
        })
    }

    fn input(
        &self,
        input: InputRefV1,
        changes: &mut ChangesV1<'_>,
    ) -> Result<EvidenceInputV1, CounterfactualEvidenceErrorV1> {
        match input {
            InputRefV1::Event(seq) => Ok(EvidenceInputV1::Event { seq }),
            InputRefV1::Change(index) => changes.change(index).map(|change| {
                let rationale = self.plan.interventions[index].rationale.clone();
                EvidenceInputV1::Intervention { change, rationale }
            }),
            InputRefV1::Other(class) => Ok(EvidenceInputV1::Other { class }),
        }
    }

    /// Whether the registry and the Plugin composition are those the
    /// generation ran with.
    fn ran_as_admitted(&self, host: &ForkEvidenceHostV1<'_>) -> bool {
        let observation = declared_observation_digest_v1(
            &host.registry.declared_intervention_targets(),
            &host.registry.declared_driver_observations(),
        );
        observation == self.declared_observation
            && host.plugin_composition_digest == self.plan.plugin_composition_digest
    }

    fn knowledge(
        &self,
        registry: &PluginRegistry,
        changes: &mut ChangesV1<'_>,
    ) -> Result<Vec<EvidenceKnowledgeV1>, CounterfactualEvidenceErrorV1> {
        let last_tick = self.last_tick();
        registry
            .plugin_drivers_v1()
            .map(
                |driver| -> Result<EvidenceKnowledgeV1, CounterfactualEvidenceErrorV1> {
                    let writes: BTreeSet<&str> = driver.writes.iter().map(Kind::as_str).collect();
                    let reads: BTreeSet<&str> = driver.reads.iter().map(Kind::as_str).collect();
                    let mut readable = self
                        .events
                        .iter()
                        .filter(|event| {
                            event.visible
                                && event.tick < last_tick
                                && reads.contains(event.event_type.as_str())
                        })
                        .map(|event| event.seq);
                    let from_seq = readable.next();
                    let through_seq = readable.next_back().or(from_seq);
                    let delivered: Vec<usize> = self
                        .plan
                        .interventions
                        .iter()
                        .enumerate()
                        .filter(|(_, intervention)| {
                            intervention.effective_tick <= last_tick
                                && driver.targets.iter().any(|target| {
                                    target.matches(
                                        intervention.target_schema_id,
                                        &intervention.target_field,
                                    )
                                })
                        })
                        .map(|(index, _)| index)
                        .collect();
                    let first = delivered
                        .len()
                        .saturating_sub(MAX_EVIDENCE_KNOWLEDGE_CHANGES_V1);
                    let last = delivered
                        .iter()
                        .skip(first)
                        .map(|index| changes.change(*index))
                        .collect::<Result<_, _>>()?;
                    Ok(EvidenceKnowledgeV1 {
                        plugin_id: driver.plugin_id.to_owned(),
                        writes: writes.into_iter().map(Kind::new).collect(),
                        reads: reads.into_iter().map(Kind::new).collect(),
                        from_seq,
                        through_seq,
                        changes_total: delivered.len(),
                        changes: last,
                    })
                },
            )
            .collect()
    }
}

impl ForkEvidenceReadV1<'static> {
    /// [`Self::begin`] over a plan the reader keeps, so the reader can move
    /// between store commands.
    ///
    /// # Errors
    /// Those of [`Self::begin`].
    pub fn begin_owned<P: ?Sized + CounterfactualStorePortV1>(
        ports: &P,
        plan: CounterfactualPlanV1,
        generation: ForkGenerationV1,
        declared_input_limit: usize,
    ) -> Result<Self, CounterfactualEvidenceErrorV1> {
        Self::start(ports, Cow::Owned(plan), generation, declared_input_limit)
    }
}

/// Whether `coordinate` is that of a Driver's output node.
const fn is_output(coordinate: &DependencyNodeCoordinateV1) -> bool {
    coordinate.scheduler_position() != 0 && coordinate.output_ordinal() != 0
}

/// The last `seq` of the Event page that starts at `from` and ends by `end`.
fn page_end(from: u64, end: u64) -> u64 {
    from.saturating_add(PAGE_EVENTS - 1).min(end)
}

/// Keep the last 16 of the offered inputs.
fn keep_last(kept: &mut Vec<InputRefV1>, input: InputRefV1) {
    let at = kept.binary_search(&input).unwrap_or_else(|at| at);
    kept.insert(at, input);
    kept.drain(..kept.len().saturating_sub(MAX_EVIDENCE_REACTION_INPUTS_V1));
}

/// The plan's Interventions, each decoded once when first listed.
struct ChangesV1<'a> {
    interventions: &'a [InterventionV1],
    values: &'a dyn CounterfactualInterventionValueReadPortV1,
    decoded: BTreeMap<usize, EvidenceChangeV1>,
}

impl ChangesV1<'_> {
    /// The change of the plan's Intervention at `index`.
    fn change(&mut self, index: usize) -> Result<EvidenceChangeV1, CounterfactualEvidenceErrorV1> {
        Ok(match self.decoded.entry(index) {
            Entry::Occupied(entry) => entry.get().clone(),
            Entry::Vacant(entry) => entry
                .insert(decode_change(&self.interventions[index], self.values)?)
                .clone(),
        })
    }
}

fn decode_change(
    intervention: &InterventionV1,
    values: &dyn CounterfactualInterventionValueReadPortV1,
) -> Result<EvidenceChangeV1, CounterfactualEvidenceErrorV1> {
    values
        .value_bytes(&intervention.value_digest)
        .ok()
        .flatten()
        .and_then(|bytes| DeliveredInterventionV1::checked(intervention, bytes.into()).ok())
        .and_then(|delivered| intervention_value_micro_from_cbor_v1(delivered.value()))
        .map(|value_micro| EvidenceChangeV1 {
            effective_tick: intervention.effective_tick,
            ordinal: intervention.ordinal,
            entity_id: intervention.target_entity_id.clone(),
            field: intervention.target_field.clone(),
            value_micro,
        })
        .ok_or(CounterfactualEvidenceErrorV1::InterventionValue)
}
