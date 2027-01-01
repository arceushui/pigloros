//! The resident room rules and what admission refuses of them.

use pos_core::MAX_FORWARDED_EVENTS_PER_DRIVER_V1;
use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use thiserror::Error;

const MICRO: i64 = 1_000_000;
const CONTENT_LIMIT: usize = 65_536;
const STEP_ENTRIES: usize = 256;

/// Why a room with model residents is refused; the text is the reason code.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ResidentAdmissionError {
    #[error("resident-rule-missing")]
    RuleMissing,
    #[error("resident-rule-range")]
    RuleRange,
    #[error("resident-tier-exceeded")]
    TierExceeded,
    #[error("catalogue-too-large")]
    CatalogueTooLarge,
    #[error("room-document-invalid")]
    DocumentInvalid,
    #[error("room-document-missing")]
    DocumentMissing,
}

/// The counts of a room that bound one resident's decision content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CatalogueSizeV1 {
    pub participants: usize,
    /// The persona and agent participants, less the resident itself.
    pub targets: usize,
    pub societies: usize,
    pub topics: usize,
}

/// The room rules a resident's behaviour reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentRulesV1 {
    /// Ticks from a request to the commit of its act.
    pub commit_distance: u64,
    /// Ticks for which heard acts are shown and an act can be answered.
    pub act_window: u64,
    pub memory_max_entries: usize,
    pub goals_max: usize,
    pub relationships_max: usize,
    /// What one resident may start with one participant in `target_window`.
    pub target_acts_max: usize,
    pub target_window: u64,
    /// Ticks for which a goodbye between two keeps a resident from starting
    /// anything with the other, never less than `act_window`.
    pub goodbye_ticks: u64,
    /// Ticks without a word between two before a new hello can be said.
    pub quiet_ticks: u64,
    /// Ticks without contact per point a friendship loses; 0 for no fading.
    pub fade_ticks: u64,
}

/// The rules of one room, named under the Agent Plugin's id.
struct RoomRules<'a> {
    plugin_id: &'a str,
    values: &'a BTreeMap<String, i64>,
}

impl RoomRules<'_> {
    /// A count is written in millionths and lies in its range.
    fn count(
        &self,
        name: &str,
        range: RangeInclusive<u64>,
    ) -> Result<Option<u64>, ResidentAdmissionError> {
        let Some(&value) = self.values.get(&format!("{}.{name}", self.plugin_id)) else {
            return Ok(None);
        };
        u64::try_from(value / MICRO)
            .ok()
            .filter(|count| value >= 0 && value % MICRO == 0 && range.contains(count))
            .map(Some)
            .ok_or(ResidentAdmissionError::RuleRange)
    }

    fn count_or(
        &self,
        name: &str,
        range: RangeInclusive<u64>,
        absent: u64,
    ) -> Result<u64, ResidentAdmissionError> {
        self.count(name, range).map(|count| count.unwrap_or(absent))
    }

    fn size_or(
        &self,
        name: &str,
        range: RangeInclusive<u64>,
        absent: u64,
    ) -> Result<usize, ResidentAdmissionError> {
        self.count_or(name, range, absent)
            .map(|count| usize::try_from(count).unwrap_or(usize::MAX))
    }

    /// Free text needs its render delay and its retention, in a room for
    /// adults only.
    fn free_text(&self) -> Result<(), ResidentAdmissionError> {
        let on = |name| self.count_or(name, 0..=1, 0).map(|value| value == 1);
        if !on("resident_free_text")? {
            return Ok(());
        }
        for name in ["resident_render_delay", "resident_speech_retention_days"] {
            self.count(name, 0..=u64::MAX)?
                .ok_or(ResidentAdmissionError::RuleMissing)?;
        }
        on("resident_adult_only")?
            .then_some(())
            .ok_or(ResidentAdmissionError::RuleRange)
    }
}

impl ResidentRulesV1 {
    /// The effective rules of a room, `None` where they give it no residents.
    ///
    /// # Errors
    ///
    /// Returns [`ResidentAdmissionError`] for a value outside its range, a
    /// missing required rule, or more residents than the rules allow.
    pub fn admit(
        plugin_id: &str,
        values: &BTreeMap<String, i64>,
        residents: usize,
    ) -> Result<Option<Self>, ResidentAdmissionError> {
        let room = RoomRules { plugin_id, values };
        for (name, range) in [
            ("resident_render_delay", 1..=8),
            ("resident_requests_per_tick", 1..=4),
            ("resident_state_events_per_cut", 1..=1),
            ("resident_reorder_window", 0..=4),
            ("resident_free_text", 0..=1),
            ("resident_adult_only", 0..=1),
            ("resident_speech_length_cap", 0..=u64::MAX),
            ("resident_speech_retention_days", 0..=u64::MAX),
        ] {
            room.count(name, range)?;
        }
        let forwarded_max = u64::try_from(MAX_FORWARDED_EVENTS_PER_DRIVER_V1).unwrap_or(u64::MAX);
        let tier = room.count_or("resident_tier_max", 0..=u64::MAX, 0)?;
        let distance = room.count("resident_commit_distance", 1..=8)?;
        let forwarded = room.count("resident_forwarded_inputs_max", 0..=forwarded_max)?;
        let rules = Self {
            commit_distance: distance.unwrap_or_default(),
            act_window: room.count_or("resident_act_window", 1..=16, 4)?,
            memory_max_entries: room.size_or("resident_memory_max_entries", 0..=256, 64)?,
            goals_max: room.size_or("resident_goals_max", 0..=8, 3)?,
            relationships_max: room.size_or("resident_relationships_max", 0..=128, 32)?,
            target_acts_max: room.size_or("resident_target_acts_max", 0..=16, 3)?,
            target_window: room.count_or("resident_target_window", 1..=256, 60)?,
            goodbye_ticks: room.count_or("resident_goodbye_ticks", 0..=256, 10)?,
            quiet_ticks: room.count_or("resident_quiet_ticks", 1..=256, 10)?,
            fade_ticks: room.count_or("resident_fade_ticks", 0..=1_000_000, 100)?,
        };
        if tier == 0 {
            return Ok(None);
        }
        let (_, forwarded) = distance
            .zip(forwarded)
            .ok_or(ResidentAdmissionError::RuleMissing)?;
        room.free_text()?;
        let residents = u64::try_from(residents).unwrap_or(u64::MAX);
        if residents > tier {
            return Err(ResidentAdmissionError::TierExceeded);
        }
        (forwarded >= residents)
            .then_some(Some(rules))
            .ok_or(ResidentAdmissionError::RuleRange)
    }

    /// Checks the bounds of one resident's decision content.
    ///
    /// No step of a request passes 256 entries, and the parts that are never
    /// dropped fit 65,536 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ResidentAdmissionError::CatalogueTooLarge`] where either bound
    /// is passed.
    pub fn admit_catalogue(&self, size: CatalogueSizeV1) -> Result<(), ResidentAdmissionError> {
        let scored = size.targets <= STEP_ENTRIES && size.topics <= STEP_ENTRIES;
        (scored && self.fixed_content_bytes(size) <= CONTENT_LIMIT)
            .then_some(())
            .ok_or(ResidentAdmissionError::CatalogueTooLarge)
    }

    /// The most bytes the never dropped parts of one content record take.
    #[must_use]
    pub fn fixed_content_bytes(&self, size: CatalogueSizeV1) -> usize {
        let targets = size.targets.min(STEP_ENTRIES);
        let topics = size.topics.min(STEP_ENTRIES);
        let window = usize::try_from(self.act_window)
            .unwrap_or(usize::MAX)
            .min(16);
        let open = topics.min(window);
        let relationships = self.relationships_max.min(targets);
        [
            10 + (75 * topics + 72) * targets,
            72 * (targets * open + window),
            66 * (targets * (open + 2) + window),
            size.participants.saturating_mul(37).saturating_add(3),
            size.societies.saturating_mul(200).saturating_add(3),
            64 + 13 * self.goals_max.min(8) + 27 * relationships,
            3 + 37 * window,
            64,
        ]
        .into_iter()
        .fold(0, usize::saturating_add)
    }
}
