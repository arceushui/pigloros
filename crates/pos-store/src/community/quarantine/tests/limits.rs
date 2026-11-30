//! `SetReason` at the erasure limits (ADR-129 revision 13, R13.1(5), R13.7
//! I136 and its revision 14 RN.5 rows case): a pre-execution `SetReason`
//! spends its pair's `F_q` share on its own CFO1 row, so it is never refused
//! for the budget, and the actor and the Timeline stay at, not above, their
//! limits. The reset's 14 is in `reset/tests.rs` (#1589); the passes that run
//! to 14 before the rows case's `SetReason`s are `pass_writer/tests/bounds.rs`
//! (#1584).
//! `SetReason` takes only the reason `Revoked` before execution, so the
//! pairs here are one `Revoked` per roster member.

use super::*;
use crate::community::erasure_budget::{
    CommunityErasureBudgetPortV1, CommunityPendingReservationV1,
};
use crate::community::pass_planner::CommunityPassReadPortV1;
use crate::erasure_budget_rows::{community_rows, erasure_row};
use pos_core::community_lifecycle::COMMUNITY_ERASURE_TARGET_LINE_V1;
use pos_core::{ArtifactDataClassV1, ArtifactRegistrationCatalogRowV1, Hash};

/// The targets line of an actor (`4,096 - R_other` with `R_other = 128`).
const TARGET_LINE: u64 = 3_968;

/// The rows bound of a Timeline (R13.1(1)).
const ROW_BOUND: u64 = 4_096;

/// The rows the rows case's pending reservation holds.
const PENDING_ROWS: u64 = 3;

/// Synthetic pending-reservation pass identifier for filling the exact limit.
const PENDING_PASS: [u8; 16] = [9; 16];

/// The parts of what T's actor and T hold, from the domain's own budget:
/// the actor's committed targets and its quarantine reserve, T's committed
/// rows and its quarantine rows, and what the pending reservations hold.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BudgetParts {
    targets: u64,
    reserve: u64,
    rows: u64,
    quarantine_rows: u64,
    pending_targets: u64,
    pending_rows: u64,
}

/// Total targets and rows currently held across committed, reserve, and
/// pending state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Held {
    targets: u64,
    rows: u64,
}

impl BudgetParts {
    const fn held(self) -> Held {
        Held {
            targets: self.targets + self.reserve + self.pending_targets,
            rows: self.rows + self.quarantine_rows + self.pending_rows,
        }
    }
}

fn budget_parts(case: &QuarantineCase) -> Fallible<BudgetParts> {
    let domain = domain(case);
    let budget = domain.erasure_budget(target())?;
    let owner = budget.actors.first().ok_or("an actor")?;
    let pending = domain.pending_erasure_demand(owner.actor);
    let row_count =
        |map: &std::collections::BTreeMap<_, u64>| map.get(&target()).copied().unwrap_or(0);
    Ok(BudgetParts {
        targets: owner.targets,
        reserve: owner.quarantine_reserve,
        rows: row_count(&budget.rows),
        quarantine_rows: row_count(&budget.quarantine_rows),
        pending_targets: pending.targets,
        pending_rows: row_count(&pending.rows),
    })
}

fn held(case: &QuarantineCase) -> Fallible<Held> {
    Ok(budget_parts(case)?.held())
}

/// The `Revoked` claim of the roster's `member`th entry.
fn revoked(member: u8) -> Claim<'static> {
    Claim {
        entry: ENTRIES[usize::from(member)],
        control: [0x40 + member; 16],
        ..claim(Basis::Artifact)
    }
}

/// What one member's committed `SetReason` changes (R13.1(5)): its CFO1 binds
/// one row and two targets, and its pair's `F_q` share gives the same back.
fn assert_member_deltas(was: &BudgetParts, now: &BudgetParts, member: u8) {
    assert_eq!(
        now.targets,
        was.targets + 2,
        "member {member}: CFO1 targets"
    );
    assert_eq!(now.reserve, was.reserve - 2, "member {member}: F_q targets");
    assert_eq!(now.rows, was.rows + 1, "member {member}: CFO1 row");
    assert_eq!(
        now.quarantine_rows,
        was.quarantine_rows - 1,
        "member {member}: F_q row"
    );
}

fn apply_revoked(case: &mut QuarantineCase, member: u8) -> Fallible<CommunityQuarantineReceiptV1> {
    Ok(set_reason(case, revoked(member))??)
}

fn verify_applied_deltas(
    case: &QuarantineCase,
    member: u8,
    before: Held,
    was: &BudgetParts,
) -> Fallible<BudgetParts> {
    let now = budget_parts(case)?;
    assert_member_deltas(was, &now, member);
    assert_eq!(now.held(), before);
    Ok(now)
}

fn repeat_already_quarantined(
    case: &mut QuarantineCase,
    member: u8,
    ledger: Hash,
    expected: &BudgetParts,
) -> TestResult {
    let repeat = set_reason(
        case,
        Claim {
            control: [0x60 + member; 16],
            ledger: Some(ledger),
            ..revoked(member)
        },
    )??;
    assert!(repeat.disposition() == Disposition::AlreadyQuarantined);
    let after = budget_parts(case)?;
    assert_eq!(after, *expected);
    Ok(())
}

/// One member's `SetReason` commits with those deltas, a repeat
/// `AlreadyQuarantined` `SetReason` spends nothing, and `held` stays at
/// `before`.
fn member_commits(case: &mut QuarantineCase, member: u8, before: Held) -> TestResult {
    let was = budget_parts(case)?;
    let first = apply_revoked(case, member)?;
    let now = verify_applied_deltas(case, member, before, &was)?;
    repeat_already_quarantined(case, member, first.selected_ledger_digest(), &now)
}

/// A `SetReason` for every roster member, each committing and leaving
/// `held` as it was.
fn every_member_commits(case: &mut QuarantineCase) -> TestResult {
    let before = held(case)?;
    let count = u8::try_from(ENTRIES.len()).map_err(|_| "roster fits in u8")?;
    for member in 0..count {
        member_commits(case, member, before)?;
    }
    Ok(())
}

/// Inserts synthetic rows and a pending reservation to bring a test case to
/// an exact boundary, then checks `verify`.
fn insert_limit_state(
    case: &mut QuarantineCase,
    rows: Vec<ArtifactRegistrationCatalogRowV1>,
    pending: CommunityPendingReservationV1,
    verify: fn(Held),
) -> TestResult {
    let domain = domain_mut(case);
    domain.store.bind_erasure_rows_for_test(target(), rows);
    domain
        .pending_reservations
        .insert((target(), PENDING_PASS), pending);
    verify(held(case)?);
    Ok(())
}

/// T's actor exactly at the community line: committed targets, `F_q` and a
/// pending reservation fill it.
fn fill_targets_line(case: &mut QuarantineCase) -> TestResult {
    assert_eq!(COMMUNITY_ERASURE_TARGET_LINE_V1, TARGET_LINE);
    let free = COMMUNITY_ERASURE_TARGET_LINE_V1 - held(case)?.targets;
    let rows = community_rows(1_000, free / 2)?;
    let pending = CommunityPendingReservationV1 {
        targets: free % 2,
        rows: 0,
    };
    insert_limit_state(case, rows, pending, |now| {
        assert_eq!(now.targets, TARGET_LINE);
    })
}

/// T's rows exactly at the bound: rows of a class that costs no targets fill
/// T's view list; three of the rows are a pending reservation's, so the held
/// sum counts the pending side too.
fn fill_rows_bound(case: &mut QuarantineCase) -> TestResult {
    let existing_rows = held(case)?.rows;
    let consented = (0..ROW_BOUND - existing_rows - PENDING_ROWS)
        .map(|seed| erasure_row("budget", ArtifactDataClassV1::ConsentedSharedData, 0, seed))
        .collect::<Fallible<Vec<_>>>()?;
    let pending = CommunityPendingReservationV1 {
        targets: 0,
        rows: PENDING_ROWS,
    };
    insert_limit_state(case, consented, pending, |now| {
        assert_eq!(now.rows, ROW_BOUND);
    })
}

fn run_limit_case(fill: fn(&mut QuarantineCase) -> TestResult, verify: fn(Held)) -> TestResult {
    let mut case = QuarantineCase::new(&SEAL, Revocation::Artifact)?;
    fill(&mut case)?;
    every_member_commits(&mut case)?;
    verify(held(&case)?);
    Ok(())
}

/// I136, targets: with T's actor exactly at the community line, a
/// `SetReason` of each member mints its CFO1 (two targets) from its own
/// `F_q` share (two targets), is never refused, and leaves the actor at the
/// line.
#[test]
fn a_set_reason_at_the_targets_line_is_never_refused() -> TestResult {
    run_limit_case(fill_targets_line, |now| {
        assert_eq!(now.targets, TARGET_LINE);
    })
}

/// RN.5 rows case: with T's rows and its `F_q` rows exactly at 4,096, a
/// `SetReason` of each member still mints its CFO1, and `rows(T)` stays at
/// 4,096.
#[test]
fn a_set_reason_at_the_rows_bound_is_never_refused() -> TestResult {
    run_limit_case(fill_rows_bound, |now| {
        assert_eq!(now.rows, ROW_BOUND);
    })
}
