//! The host-only Timeline scope of one subject (Redmine #1582, ADR-142 P5).
//!
//! A subject export pins the Timelines an ADR-136 section 3 erasure would
//! freeze, including those already access-frozen, which every ordinary
//! listing hides. This module holds the metadata row a store reports for one
//! Timeline and the pure selection of the subject's scope from every row.
//! A row never carries an Event, a name or a head.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use crate::{EntityId, Seq, TimelineId};

/// The metadata a store reports for one Timeline of a subject's scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostTimelineScopeRowV1 {
    /// The Timeline.
    pub id: TimelineId,
    /// Its durable owner, `None` when it is unassigned.
    pub owner: Option<EntityId>,
    /// Its parent and Fork sequence, `None` for a root.
    pub fork_point: Option<(TimelineId, Seq)>,
    /// Whether the erasure fence refuses a read of it with `AccessFrozen`.
    /// Any other refusal fails the whole read instead of producing a row.
    pub frozen: bool,
    /// Whether the generic store reads hide the Timeline as a whole, because it
    /// or a Fork ancestor of it holds geographic evidence. It is independent of
    /// `frozen`.
    pub withheld: bool,
}

/// The capability to read the host-only Timeline scope of a subject.
///
/// Only the erasure host mints it, from the containment gate it owns
/// ([`crate::ErasureContainmentGateV1::host_timeline_read_permit`]); a store
/// accepts it only when it was minted by the gate the store is bound to, so a
/// holder of a store alone cannot list the Timelines the erasure fence hides.
#[derive(Debug)]
pub struct HostTimelineReadPermitV1 {
    gate_identity: Arc<()>,
}

impl HostTimelineReadPermitV1 {
    pub(crate) const fn for_gate(gate_identity: Arc<()>) -> Self {
        Self { gate_identity }
    }

    pub(crate) const fn gate_identity(&self) -> &Arc<()> {
        &self.gate_identity
    }
}

/// Select the scope of `owner` from every Timeline row of a store.
///
/// The scope is every Timeline `owner` owns and every Fork descendant of
/// one by `fork_point` lineage, whatever its owner, as the erasure closure
/// selects them. Timelines named in `excluded` are left out before the
/// lineage is followed, so a descendant of an excluded Timeline is in the
/// scope only when `owner` owns it. The rows come back in ascending Timeline
/// order, those before `from` left out after the lineage is followed, at most
/// `maximum + 1` of them: a longer answer than `maximum` tells the caller that
/// more follow. The selection reads metadata
/// only: the flags of each row are carried through untouched, so a store can
/// select first and fence only the selected rows.
#[must_use]
pub fn select_subject_timeline_scope(
    rows: Vec<HostTimelineScopeRowV1>,
    owner: EntityId,
    excluded: &[TimelineId],
    from: Option<TimelineId>,
    maximum: usize,
) -> Vec<HostTimelineScopeRowV1> {
    // Indexed once: the excluded list can be as long as the store's Timelines.
    let excluded = excluded.iter().copied().collect::<BTreeSet<_>>();
    let kept = rows
        .into_iter()
        .filter(|row| !excluded.contains(&row.id))
        .collect::<Vec<_>>();
    let roots = kept
        .iter()
        .filter(|row| row.owner == Some(owner))
        .map(|row| row.id)
        .collect::<BTreeSet<_>>();
    let scope = lineage_closure(roots, &children_by_parent(&kept));
    let mut selected = kept
        .into_iter()
        .filter(|row| scope.contains(&row.id) && from.is_none_or(|from| row.id >= from))
        .collect::<Vec<_>>();
    selected.sort_by_key(|row| row.id);
    selected.truncate(maximum.saturating_add(1));
    selected
}

fn children_by_parent(rows: &[HostTimelineScopeRowV1]) -> BTreeMap<TimelineId, Vec<TimelineId>> {
    let mut children = BTreeMap::<TimelineId, Vec<TimelineId>>::new();
    for row in rows {
        if let Some((parent, _)) = row.fork_point {
            children.entry(parent).or_default().push(row.id);
        }
    }
    children
}

fn lineage_closure(
    mut scope: BTreeSet<TimelineId>,
    children: &BTreeMap<TimelineId, Vec<TimelineId>>,
) -> BTreeSet<TimelineId> {
    let mut pending = scope.iter().copied().collect::<Vec<_>>();
    while let Some(parent) = pending.pop() {
        let fresh = children
            .get(&parent)
            .into_iter()
            .flatten()
            .filter(|child| scope.insert(**child))
            .copied()
            .collect::<Vec<_>>();
        pending.extend(fresh);
    }
    scope
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use ulid::Ulid;

    use super::*;

    fn hts_timeline_id(number: u128) -> TimelineId {
        TimelineId::from_ulid(Ulid::from(number))
    }

    fn hts_entity_id(number: u128) -> EntityId {
        EntityId::from_ulid(Ulid::from(number))
    }

    fn hts_timeline_ids(numbers: &[u128]) -> Vec<TimelineId> {
        numbers.iter().copied().map(hts_timeline_id).collect()
    }

    fn hts_row(
        id: u128,
        owner: Option<u128>,
        parent: Option<u128>,
        frozen: bool,
    ) -> HostTimelineScopeRowV1 {
        HostTimelineScopeRowV1 {
            id: hts_timeline_id(id),
            owner: owner.map(hts_entity_id),
            fork_point: parent.map(|parent| (hts_timeline_id(parent), Seq::from_u64(1))),
            frozen,
            withheld: false,
        }
    }

    fn hts_row_ids(rows: &[HostTimelineScopeRowV1]) -> Vec<TimelineId> {
        rows.iter().map(|row| row.id).collect()
    }

    fn hts_selected(
        rows: Vec<HostTimelineScopeRowV1>,
        excluded: &[u128],
        maximum: usize,
    ) -> Vec<HostTimelineScopeRowV1> {
        let excluded = hts_timeline_ids(excluded);
        select_subject_timeline_scope(rows, hts_entity_id(7), &excluded, None, maximum)
    }

    #[test]
    fn the_scope_is_the_owned_timelines_and_their_descendants_whatever_the_owner() {
        let rows = vec![
            hts_row(1, Some(7), None, false),
            hts_row(2, Some(8), Some(1), true),
            hts_row(3, Some(8), Some(2), false),
            hts_row(4, Some(8), None, false),
            hts_row(5, None, Some(4), false),
            hts_row(6, Some(7), Some(4), false),
        ];
        let scope = hts_selected(rows, &[], 10);
        assert_eq!(hts_row_ids(&scope), hts_timeline_ids(&[1, 2, 3, 6]));
        assert!(scope[1].frozen);
        assert_eq!(scope[1].owner, Some(hts_entity_id(8)));
        assert_eq!(
            scope[1].fork_point,
            Some((hts_timeline_id(1), Seq::from_u64(1)))
        );
    }

    #[test]
    fn a_foreign_root_and_an_unowned_root_are_never_in_the_scope() {
        let rows = vec![
            hts_row(1, Some(8), None, false),
            hts_row(2, None, None, false),
        ];
        assert!(hts_selected(rows, &[], 10).is_empty());
        assert!(hts_selected(Vec::new(), &[], 10).is_empty());
    }

    #[test]
    fn an_excluded_timeline_is_dropped_before_its_lineage_is_followed() {
        let rows = vec![
            hts_row(1, Some(7), None, false),
            hts_row(2, Some(8), Some(1), false),
            hts_row(3, Some(8), Some(2), false),
            hts_row(4, Some(7), Some(2), false),
        ];
        let scope = hts_selected(rows.clone(), &[2], 10);
        assert_eq!(hts_row_ids(&scope), hts_timeline_ids(&[1, 4]));
        let owned = hts_selected(rows, &[4], 10);
        assert_eq!(hts_row_ids(&owned), hts_timeline_ids(&[1, 2, 3]));
    }

    /// The set of a full store: every row is excluded, and the selection
    /// stays well inside the two seconds an export build has.
    #[test]
    fn eighty_thousand_excluded_rows_are_selected_within_the_build_budget() {
        let rows = (1..=80_000)
            .map(|number| hts_row(number, Some(7), None, false))
            .collect::<Vec<_>>();
        let excluded = (1..=80_000).rev().collect::<Vec<_>>();
        let started = std::time::Instant::now();
        assert!(hts_selected(rows, &excluded, 10).is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn the_rows_come_back_in_ascending_timeline_order() {
        let rows = vec![
            hts_row(9, Some(7), None, false),
            hts_row(3, Some(7), None, false),
            hts_row(6, Some(7), Some(3), false),
        ];
        let scope = hts_selected(rows, &[], 10);
        assert_eq!(hts_row_ids(&scope), hts_timeline_ids(&[3, 6, 9]));
    }

    #[test]
    fn the_answer_holds_one_row_past_the_maximum() {
        let rows = (1..=4)
            .map(|number| hts_row(number, Some(7), None, false))
            .collect::<Vec<_>>();
        let lengths = [0, 1, 2, 3, 4, usize::MAX]
            .map(|maximum| hts_selected(rows.clone(), &[], maximum).len());
        assert_eq!(lengths, [1, 2, 3, 4, 4, 4]);
    }

    fn hts_from(rows: Vec<HostTimelineScopeRowV1>, from: u128, maximum: usize) -> Vec<TimelineId> {
        let from = Some(hts_timeline_id(from));
        let scope = select_subject_timeline_scope(rows, hts_entity_id(7), &[], from, maximum);
        hts_row_ids(&scope)
    }

    #[test]
    fn rows_before_the_start_are_left_out_after_the_lineage_is_followed() {
        // Timeline 4 is in the scope only through its parent 1.
        let rows = vec![
            hts_row(4, Some(8), Some(1), false),
            hts_row(1, Some(7), None, false),
            hts_row(3, Some(7), None, false),
            hts_row(5, Some(7), None, false),
            hts_row(2, Some(7), None, false),
        ];
        assert_eq!(hts_from(rows.clone(), 3, 10), hts_timeline_ids(&[3, 4, 5]));
        assert_eq!(
            hts_from(rows.clone(), 1, 10),
            hts_timeline_ids(&[1, 2, 3, 4, 5])
        );
        assert_eq!(hts_from(rows.clone(), 3, 1), hts_timeline_ids(&[3, 4]));
        assert!(hts_from(rows, 6, 10).is_empty());
    }

    #[test]
    fn a_lineage_cycle_ends() {
        let rows = vec![
            hts_row(1, Some(7), Some(2), false),
            hts_row(2, Some(8), Some(1), false),
        ];
        let scope = hts_selected(rows, &[], 10);
        assert_eq!(hts_row_ids(&scope), hts_timeline_ids(&[1, 2]));
    }
}
