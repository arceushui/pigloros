//! A `SetReason` over the ledger a reset leaves: the new CQR1's horizon is
//! the failure horizon, or the earlier horizon of a reason a failure Abort
//! has since re-activated.

use super::*;
use std::collections::BTreeMap;

/// The ledger head the seeded ledgers carry.
const HEAD: u8 = 0x93;

/// The horizon the new `SetReason` leaves its ledger with, over `ledger`
/// under a profile whose quarantine horizon is [`EXPIRES`].
fn horizon_after_set_reason(ledger: QuarantineLedgerV1) -> Fallible<u64> {
    let roster = Roster::release_one()?;
    let (mut booted, material) = Bootstrapped::revoked(&SEAL, &roster, Revocation::Artifact)?;
    let rows = roster.rows()?;
    let profile = profile_with_quarantine(&rows, booted.world.catalogue, EXPIRES)?;
    let receipt = initialize_target(&SEAL, &mut booted, &roster, &profile)??;
    let mut case = QuarantineCase {
        head: initial_head(&receipt)?,
        domain: booted,
        roster: Roster::release_one()?,
        material,
    };
    let implementation = Roster::release_one()?.implementation;
    let key = CommunityQuarantineKeyV1::new(target(), ENTRIES[0], &implementation)?.digest();
    let head = ledger.head;
    case.domain
        .world
        .domain
        .quarantine_index
        .insert(key, ledger);
    with_set_reason(
        &SEAL,
        &mut case,
        &profile,
        &release_one(),
        Claim {
            ledger: Some(head),
            ..claim(Basis::Artifact)
        },
        |world, metadata, context, call| {
            world
                .domain
                .set_quarantine_reason(&SEAL, context, &mut world.authority, metadata, call)
        },
    )??;
    Ok(domain(&case)
        .quarantine_index
        .get(&key)
        .ok_or("no ledger")?
        .evidence_not_after_micros)
}

/// After a reset the ledger is empty with the metadata horizon, so the new
/// reason's CQR1 carries its own failure horizon, which is earlier.
#[test]
fn a_set_reason_after_a_reset_has_its_failure_horizon() -> TestResult {
    let after_reset = QuarantineLedgerV1 {
        head: hash(HEAD),
        ordinal: 4,
        reasons: Vec::new(),
        evidence_not_after_micros: HORIZON,
        states: BTreeMap::new(),
    };
    assert_eq!(horizon_after_set_reason(after_reset)?, EXPIRES);
    Ok(())
}

/// A failure Abort that re-activated a reason first leaves an earlier ledger
/// horizon, which the new reason's CQR1 keeps.
#[test]
fn a_reason_a_failure_abort_re_activated_keeps_the_earlier_horizon() -> TestResult {
    let earlier = EXPIRES - 5_000;
    let reactivated = QuarantineLedgerV1 {
        head: hash(HEAD),
        ordinal: 5,
        reasons: vec![Evidence {
            reason: Reason::Trapped,
            failure_evidence_digest: hash(0x94),
        }],
        evidence_not_after_micros: earlier,
        states: BTreeMap::from([(
            Reason::Trapped.code(),
            QuarantineReasonStateV1 {
                evidence_not_after_micros: earlier,
                share_spent: false,
            },
        )]),
    };
    assert_eq!(horizon_after_set_reason(reactivated)?, earlier);
    Ok(())
}
