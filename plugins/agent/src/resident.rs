//! The behaviour of a model resident: what it may say and when, what it keeps
//! and how its friendships fade.
//!
//! Everything here is a pure function of the room's settings and of the items a
//! resident is given. It reads no Event, no Projection and no clock.

use pos_core::ids::EntityId;
use std::collections::BTreeSet;

pub mod act;
pub mod rules;
pub mod speech;
pub mod step;

/// What the bound room revision fixes for one resident's behaviour.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentRoomV1 {
    pub rules: rules::ResidentRulesV1,
    /// The listed persona and agent participants, whom a resident may address.
    pub targets: BTreeSet<EntityId>,
    /// The listed personas, of whom a resident keeps nothing.
    pub persons: BTreeSet<EntityId>,
    pub speech_topics: BTreeSet<u16>,
    pub memory_rules: Vec<step::MemoryRuleV1>,
    pub goal_rules: Vec<step::GoalRuleV1>,
}
