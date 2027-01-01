// Fixtures shared by the `resident_prompt`, `resident_speech`, `resident_step`
// and `resident_traces` binaries, which all use every item here.
//
// Each binary `include!`s this file, so the helpers are private items at its
// crate root. Paths are fully qualified so the including file's imports never
// clash.

trait TestValueExt<T> {
    fn test_ok(self) -> T;
}

impl<T, E: std::fmt::Debug> TestValueExt<T> for Result<T, E> {
    fn test_ok(self) -> T {
        self.unwrap_or_else(|error| {
            std::panic::resume_unwind(Box::new(format!("unexpected fixture error: {error:?}")))
        })
    }
}

impl<T> TestValueExt<T> for Option<T> {
    fn test_ok(self) -> T {
        self.ok_or("no value").test_ok()
    }
}

/// The entity whose 16 bytes count up from `start`, as the Python model's do.
fn id(start: u8) -> pos_core::ids::EntityId {
    let mut bytes = [0_u8; 16];
    for (byte, value) in bytes.iter_mut().zip(start..) {
        *byte = value;
    }
    pos_core::ids::EntityId::from_ulid(ulid::Ulid::from(bytes))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").test_ok();
        text
    })
}

/// The default rules of a room whose answers take one Tick.
const fn rules() -> pos_plugin_agent::resident::rules::ResidentRulesV1 {
    pos_plugin_agent::resident::rules::ResidentRulesV1 {
        commit_distance: 1,
        act_window: 4,
        memory_max_entries: 64,
        goals_max: 2,
        relationships_max: 32,
        target_acts_max: 3,
        target_window: 60,
        goodbye_ticks: 10,
        quiet_ticks: 10,
        fade_ticks: 100,
    }
}

/// A room of the resident `0x10` and the agents `0xA0`, `0xB0` and `0xC0`.
fn room(
    rules: pos_plugin_agent::resident::rules::ResidentRulesV1,
) -> pos_plugin_agent::resident::ResidentRoomV1 {
    pos_plugin_agent::resident::ResidentRoomV1 {
        rules,
        targets: [0x10, 0xA0, 0xB0, 0xC0].map(id).into(),
        persons: std::collections::BTreeSet::new(),
        speech_topics: [1, 2].into(),
        memory_rules: Vec::new(),
        goal_rules: Vec::new(),
    }
}

/// An act as the host writes it from a committed choice.
const fn act(
    tick: u64,
    actor: pos_core::ids::EntityId,
    target: pos_core::ids::EntityId,
    kind: pos_plugin_agent::protocol::choice::SpeechKindV1,
    topic: Option<u16>,
    names: Option<u64>,
) -> pos_plugin_agent::resident::act::SpeechActV1 {
    pos_plugin_agent::resident::act::SpeechActV1 {
        tick,
        actor,
        target,
        kind,
        topic,
        names,
    }
}

/// The items of the acts `resident` did or was the target of.
fn items_of(
    resident: pos_core::ids::EntityId,
    acts: &[pos_plugin_agent::resident::act::SpeechActV1],
) -> Vec<pos_plugin_agent::protocol::content::ObservedItemV1> {
    acts.iter()
        .filter(|act| act.actor == resident || act.target == resident)
        .map(pos_plugin_agent::resident::act::SpeechActV1::item)
        .collect()
}
