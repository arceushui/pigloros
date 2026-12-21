use std::collections::BTreeMap;

use crate::sandbox_provider_protocol::CgroupCounters;

pub(super) fn parse(sources: &[Vec<u8>; 4]) -> Option<CgroupCounters> {
    let [memory, swap, pids, cpu] = sources;
    let (memory, swap, pids, cpu) = (flat(memory)?, flat(swap)?, flat(pids)?, flat(cpu)?);
    Some(CgroupCounters {
        oom_kill: *memory.get("oom_kill")?,
        memory_max: *memory.get("max")?,
        swap_max: *swap.get("max")?,
        pids_max: *pids.get("max")?,
        nr_throttled: *cpu.get("nr_throttled")?,
        throttled_usec: *cpu.get("throttled_usec")?,
    })
}

fn flat(source: &[u8]) -> Option<BTreeMap<&str, u64>> {
    let text = std::str::from_utf8(source)
        .ok()
        .filter(|text| text.ends_with('\n'))?;
    let mut counters = BTreeMap::new();
    text.lines()
        .all(|line| {
            let mut fields = line.split_ascii_whitespace();
            match (fields.next(), fields.next(), fields.next()) {
                (Some(key), Some(value), None) => {
                    counter(value).is_some_and(|value| counters.insert(key, value).is_none())
                }
                _ => false,
            }
        })
        .then_some(counters)
}

fn counter(value: &str) -> Option<u64> {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
}
