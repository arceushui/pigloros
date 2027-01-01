//! `RSS1` and `RST1`: a resident's state and the Event that changes it.

use super::content::{ContentValueV1, GoalV1};
use super::wire::{
    array_of, canonical, encoded, entity_of, int_of, is_ascending, record_start, write_entity,
    write_int, write_list, write_optional, Decoded, Fields,
};
use super::{write_array, write_uint, AgentDecisionError};
use ciborium::value::Value;
use pos_core::ids::EntityId;
use std::collections::BTreeMap;

const STATE_LIMIT: usize = 65_536;
const EVENT_LIMIT: usize = 8192;
const MAX_SALIENCE: u32 = 1 << 30;
const MAX_FAMILIARITY: u16 = 1000;
const MAX_CLOSENESS: u16 = 1000;
const SET_TAG: u8 = 0;
const REMOVE_TAG: u8 = 1;

const STATE_MAGIC: [u8; 4] = *b"RSS1";
const EVENT_MAGIC: [u8; 4] = *b"RST1";

/// What identifies one memory entry: its code and values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryKeyV1 {
    pub kind: u16,
    pub values: Vec<ContentValueV1>,
}

impl MemoryKeyV1 {
    /// No memory value is a boolean.
    fn is_valid(&self) -> bool {
        !self
            .values
            .iter()
            .any(|value| matches!(value, ContentValueV1::Boolean(_)))
    }

    fn write_elements(&self, output: &mut Vec<u8>) {
        write_uint(output, u64::from(self.kind));
        write_list(output, &self.values, ContentValueV1::write);
    }

    /// The bytes entries are ordered and told apart by: `[kind, values]`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encoded(|output| self.write(output))
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 2);
        self.write_elements(output);
    }

    fn from_fields(fields: &mut Fields) -> Decoded<Self> {
        Ok(Self {
            kind: fields.int()?,
            values: fields.list(ContentValueV1::read)?,
        })
    }
}

/// One memory entry of a resident.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateMemoryV1 {
    pub key: MemoryKeyV1,
    /// At most 2^30.
    pub salience: u32,
    /// The Tick of the last item that set the entry.
    pub tick: u64,
}

impl StateMemoryV1 {
    fn is_valid(&self) -> bool {
        self.salience <= MAX_SALIENCE && self.key.is_valid()
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 4);
        self.key.write_elements(output);
        write_uint(output, u64::from(self.salience));
        write_uint(output, self.tick);
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        Ok(Self {
            key: MemoryKeyV1::from_fields(&mut fields)?,
            salience: fields.int()?,
            tick: fields.int()?,
        })
    }
}

/// What a resident holds about one other, as stored and not as faded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateRelationshipV1 {
    pub entity: EntityId,
    /// 0 to 1,000.
    pub familiarity: u16,
    /// −1,000 to 1,000.
    pub trust: i16,
    /// −1,000 to 1,000.
    pub affinity: i16,
    /// The Tick of the last act between the two.
    pub heard: u64,
    /// The Tick of the last response, if there was one.
    pub exchanged: Option<u64>,
}

impl StateRelationshipV1 {
    const fn is_valid(&self) -> bool {
        self.familiarity <= MAX_FAMILIARITY
            && self.trust.unsigned_abs() <= MAX_CLOSENESS
            && self.affinity.unsigned_abs() <= MAX_CLOSENESS
    }

    fn write(&self, output: &mut Vec<u8>) {
        write_array(output, 6);
        write_entity(output, self.entity);
        write_uint(output, u64::from(self.familiarity));
        write_int(output, i128::from(self.trust));
        write_int(output, i128::from(self.affinity));
        write_uint(output, self.heard);
        write_optional(output, self.exchanged, |tick, output| {
            write_uint(output, tick);
        });
    }

    fn from_fields(entity: EntityId, fields: &mut Fields) -> Decoded<Self> {
        Ok(Self {
            entity,
            familiarity: fields.int()?,
            trust: fields.int()?,
            affinity: fields.int()?,
            heard: fields.int()?,
            exchanged: fields.optional(int_of)?,
        })
    }

    fn read(value: Value) -> Decoded<Self> {
        let mut fields = Fields::of(value)?;
        let entity = fields.entity()?;
        Self::from_fields(entity, &mut fields)
    }
}

fn write_goal(goal: &GoalV1, output: &mut Vec<u8>) {
    goal.write(output);
}

fn write_removed_entity(entity: &EntityId, output: &mut Vec<u8>) {
    write_array(output, 1);
    write_entity(output, *entity);
}

fn are_memory_entries(entries: &[StateMemoryV1]) -> bool {
    entries.iter().all(StateMemoryV1::is_valid)
        && is_ascending(entries, |entry, output| entry.key.write(output))
}

fn are_goals(goals: &[GoalV1]) -> bool {
    is_ascending(goals, |goal, output| {
        write_uint(output, u64::from(goal.goal));
    })
}

fn are_relationships(relationships: &[StateRelationshipV1]) -> bool {
    relationships.iter().all(StateRelationshipV1::is_valid)
        && is_ascending(relationships, |relationship, output| {
            write_entity(output, relationship.entity);
        })
}

/// The fields of a `RSS1` record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateRecordFieldsV1 {
    pub resident: EntityId,
    /// The last Tick observed; `None` in the empty state.
    pub horizon: Option<u64>,
    /// Ascending by the bytes of each entry's key.
    pub memory: Vec<StateMemoryV1>,
    /// Ascending by goal code.
    pub goals: Vec<GoalV1>,
    /// Ascending by entity.
    pub relationships: Vec<StateRelationshipV1>,
}

impl StateRecordFieldsV1 {
    fn is_valid(&self) -> bool {
        are_memory_entries(&self.memory)
            && are_goals(&self.goals)
            && are_relationships(&self.relationships)
    }
}

/// `RSS1`: the fold of a resident's state Events.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateRecordV1(StateRecordFieldsV1);

impl StateRecordV1 {
    /// The state of a resident with no state Event.
    #[must_use]
    pub const fn empty(resident: EntityId) -> Self {
        Self(StateRecordFieldsV1 {
            resident,
            horizon: None,
            memory: Vec::new(),
            goals: Vec::new(),
            relationships: Vec::new(),
        })
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for a value
    /// outside its scale, a disordered list or a record over 65,536 bytes.
    pub fn try_new(fields: StateRecordFieldsV1) -> Result<Self, AgentDecisionError> {
        let valid = fields.is_valid();
        let state = Self(fields);
        (valid && state.encode().len() <= STATE_LIMIT)
            .then_some(state)
            .ok_or(AgentDecisionError::InconsistentModelRecord)
    }

    #[must_use]
    pub const fn fields(&self) -> &StateRecordFieldsV1 {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let fields = &self.0;
        let mut output = record_start(7, STATE_MAGIC, 1);
        write_entity(&mut output, fields.resident);
        write_optional(&mut output, fields.horizon, |horizon, output| {
            write_uint(output, horizon);
        });
        write_list(&mut output, &fields.memory, StateMemoryV1::write);
        write_list(&mut output, &fields.goals, write_goal);
        write_list(
            &mut output,
            &fields.relationships,
            StateRelationshipV1::write,
        );
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical or inconsistent input.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, STATE_LIMIT)?;
        fields.header()?;
        let state = Self::try_new(StateRecordFieldsV1 {
            resident: fields.entity()?,
            horizon: fields.optional(int_of)?,
            memory: fields.list(StateMemoryV1::read)?,
            goals: fields.list(GoalV1::read)?,
            relationships: fields.list(StateRelationshipV1::read)?,
        })?;
        canonical(input, state, Self::encode)
    }
}

/// The fields of a `RST1` Event. Removals apply before sets.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentStateEventFieldsV1 {
    pub resident: EntityId,
    /// The step's Tick T, at least 1; the horizon the Event sets is T − 1.
    pub tick: u64,
    pub removed_memory: Vec<MemoryKeyV1>,
    pub set_memory: Vec<StateMemoryV1>,
    /// Each goal with its new progress.
    pub set_goals: Vec<GoalV1>,
    pub removed_relationships: Vec<EntityId>,
    pub set_relationships: Vec<StateRelationshipV1>,
}

impl ResidentStateEventFieldsV1 {
    fn removals_are_valid(&self) -> bool {
        self.removed_memory.iter().all(MemoryKeyV1::is_valid)
            && is_ascending(&self.removed_memory, MemoryKeyV1::write)
            && is_ascending(&self.removed_relationships, write_removed_entity)
    }

    fn is_valid(&self) -> bool {
        self.tick > 0
            && self.removals_are_valid()
            && are_memory_entries(&self.set_memory)
            && are_goals(&self.set_goals)
            && are_relationships(&self.set_relationships)
    }

    fn write_memory_operations(&self, output: &mut Vec<u8>) {
        write_array(output, self.removed_memory.len() + self.set_memory.len());
        for key in &self.removed_memory {
            write_array(output, 3);
            write_uint(output, u64::from(REMOVE_TAG));
            key.write_elements(output);
        }
        for entry in &self.set_memory {
            write_array(output, 2);
            write_uint(output, u64::from(SET_TAG));
            entry.write(output);
        }
    }

    fn write_relationship_operations(&self, output: &mut Vec<u8>) {
        let length = self.removed_relationships.len() + self.set_relationships.len();
        write_array(output, length);
        for entity in &self.removed_relationships {
            write_removed_entity(entity, output);
        }
        for relationship in &self.set_relationships {
            relationship.write(output);
        }
    }

    fn read_memory_operation(&mut self, value: Value) -> Decoded<()> {
        let mut fields = Fields::of(value)?;
        let tag: u8 = fields.int()?;
        match tag {
            SET_TAG => {
                let entry = fields.value().and_then(StateMemoryV1::read)?;
                self.set_memory.push(entry);
            }
            REMOVE_TAG => {
                let key = MemoryKeyV1::from_fields(&mut fields)?;
                self.removed_memory.push(key);
            }
            _ => return Err(AgentDecisionError::MalformedWire),
        }
        Ok(())
    }

    fn read_relationship_operation(&mut self, value: Value) -> Decoded<()> {
        let values = array_of(value)?;
        if let [entity] = values.as_slice() {
            self.removed_relationships.push(entity_of(entity.clone())?);
        } else {
            let relationship = StateRelationshipV1::read(Value::Array(values))?;
            self.set_relationships.push(relationship);
        }
        Ok(())
    }
}

/// `RST1`: the payload of `agent.resident_state.v1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentStateEventV1(ResidentStateEventFieldsV1);

impl ResidentStateEventV1 {
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for Tick 0, a
    /// value outside its scale, a disordered group or an Event over 8,192
    /// bytes.
    pub fn try_new(fields: ResidentStateEventFieldsV1) -> Result<Self, AgentDecisionError> {
        let valid = fields.is_valid();
        let event = Self(fields);
        (valid && event.encode().len() <= EVENT_LIMIT)
            .then_some(event)
            .ok_or(AgentDecisionError::InconsistentModelRecord)
    }

    #[must_use]
    pub const fn fields(&self) -> &ResidentStateEventFieldsV1 {
        &self.0
    }

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let fields = &self.0;
        let mut output = record_start(8, EVENT_MAGIC, 1);
        write_entity(&mut output, fields.resident);
        write_uint(&mut output, fields.tick);
        write_uint(&mut output, fields.tick.saturating_sub(1));
        fields.write_memory_operations(&mut output);
        write_list(&mut output, &fields.set_goals, write_goal);
        fields.write_relationship_operations(&mut output);
        output
    }

    /// # Errors
    ///
    /// Returns [`AgentDecisionError`] for non-canonical or inconsistent input.
    pub fn decode(input: &[u8]) -> Result<Self, AgentDecisionError> {
        let mut fields = Fields::open(input, EVENT_LIMIT)?;
        fields.header()?;
        let mut event = ResidentStateEventFieldsV1 {
            resident: fields.entity()?,
            tick: fields.int()?,
            removed_memory: Vec::new(),
            set_memory: Vec::new(),
            set_goals: Vec::new(),
            removed_relationships: Vec::new(),
            set_relationships: Vec::new(),
        };
        fields.value()?;
        fields
            .value()
            .and_then(array_of)?
            .into_iter()
            .try_for_each(|value| event.read_memory_operation(value))?;
        event.set_goals = fields.list(GoalV1::read)?;
        fields
            .value()
            .and_then(array_of)?
            .into_iter()
            .try_for_each(|value| event.read_relationship_operation(value))?;
        canonical(input, Self::try_new(event)?, Self::encode)
    }

    /// The state after this Event.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InconsistentModelRecord`] for another
    /// resident's state, or a result outside the state record's limits.
    pub fn apply(&self, state: &StateRecordV1) -> Result<StateRecordV1, AgentDecisionError> {
        let event = &self.0;
        let before = state.fields();
        if before.resident != event.resident {
            return Err(AgentDecisionError::InconsistentModelRecord);
        }
        let mut memory: BTreeMap<_, _> = before
            .memory
            .iter()
            .map(|entry| (entry.key.encode(), entry))
            .collect();
        for key in &event.removed_memory {
            memory.remove(&key.encode());
        }
        memory.extend(
            event
                .set_memory
                .iter()
                .map(|entry| (entry.key.encode(), entry)),
        );
        let goals: BTreeMap<_, _> = before
            .goals
            .iter()
            .chain(&event.set_goals)
            .map(|goal| (goal.goal, *goal))
            .collect();
        let mut relationships: BTreeMap<_, _> = before
            .relationships
            .iter()
            .map(|relationship| (relationship.entity, *relationship))
            .collect();
        for entity in &event.removed_relationships {
            relationships.remove(entity);
        }
        relationships.extend(
            event
                .set_relationships
                .iter()
                .map(|relationship| (relationship.entity, *relationship)),
        );
        StateRecordV1::try_new(StateRecordFieldsV1 {
            resident: event.resident,
            horizon: Some(event.tick - 1),
            memory: memory.into_values().cloned().collect(),
            goals: goals.into_values().collect(),
            relationships: relationships.into_values().collect(),
        })
    }
}
