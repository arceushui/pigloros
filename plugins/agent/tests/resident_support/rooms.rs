// The memory and goal rules of the Python model, shared by the `resident_step`
// and `resident_traces` binaries, which both use every item here.

const fn trigger(
    event: pos_plugin_agent::resident::step::ItemEventV1,
    code: u16,
    role: pos_plugin_agent::resident::step::ItemRoleV1,
    topic: Option<u16>,
) -> pos_plugin_agent::resident::step::ItemTriggerV1 {
    pos_plugin_agent::resident::step::ItemTriggerV1 {
        event,
        code,
        role,
        topic,
    }
}

fn memory_rules() -> Vec<pos_plugin_agent::resident::step::MemoryRuleV1> {
    use pos_plugin_agent::resident::step::ItemEventV1::{Act, Fact};
    use pos_plugin_agent::resident::step::ItemRoleV1::{Actor, Observer, Target};
    [
        (1, trigger(Act, 2, Target, None), 100, 10),
        (2, trigger(Act, 5, Actor, None), 200, 0),
        (3, trigger(Act, 1, Target, None), 50, 5),
        (4, trigger(Act, 3, Target, Some(1)), 100, 1),
        (5, trigger(Act, 4, Actor, None), 300, 7),
        (6, trigger(Fact, 2, Observer, None), 120, 3),
        (7, trigger(Act, 2, Observer, None), 900, 1),
    ]
    .map(
        |(code, trigger, salience, reinforce)| pos_plugin_agent::resident::step::MemoryRuleV1 {
            code,
            trigger,
            salience,
            reinforce,
        },
    )
    .into()
}

fn goal_rules() -> Vec<pos_plugin_agent::resident::step::GoalRuleV1> {
    use pos_plugin_agent::resident::step::ItemEventV1::{Act, Fact};
    use pos_plugin_agent::resident::step::ItemRoleV1::{Actor, Observer, Target};
    [
        (1, vec![(trigger(Act, 1, Actor, None), 2)], 5),
        (
            2,
            vec![
                (trigger(Act, 2, Target, None), 1),
                (trigger(Act, 2, Target, Some(2)), 3),
            ],
            100,
        ),
        (3, vec![(trigger(Fact, 2, Observer, None), 1)], 2),
    ]
    .map(
        |(code, progress, target)| pos_plugin_agent::resident::step::GoalRuleV1 {
            code,
            progress: progress
                .into_iter()
                .map(
                    |(trigger, delta)| pos_plugin_agent::resident::step::GoalProgressV1 {
                        trigger,
                        delta,
                    },
                )
                .collect(),
            target,
        },
    )
    .into()
}
