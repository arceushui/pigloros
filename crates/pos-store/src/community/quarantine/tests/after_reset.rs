//! A `SetReason` over the ledger a reset leaves: the new CQR1's horizon is
//! the failure horizon, or the earlier horizon of a reason a failure Abort
//! has since re-activated.

use super::*;
use crate::plugin_trust_registry_fixtures::Material;
use pos_core::Hash;
use std::collections::BTreeMap;

/// The ledger head the seeded ledgers carry.
const HEAD: u8 = 0x93;

/// The roster, the revoked-release domain and its material.
fn revoked_domain() -> Fallible<(Roster, Bootstrapped, Material)> {
    let roster = Roster::release_one()?;
    let (booted, material) = Bootstrapped::revoked(&SEAL, &roster, Revocation::Artifact)?;
    Ok((roster, booted, material))
}

/// Initialize [`target`] under a quarantine horizon of [`EXPIRES`]; its
/// committed head.
fn initialize_short(roster: &Roster, booted: &mut Bootstrapped) -> Fallible<Hash> {
    let rows = roster.rows()?;
    let profile = profile_with_quarantine(&rows, booted.world.catalogue, EXPIRES)?;
    let receipt = initialize_target(&SEAL, booted, roster, &profile)??;
    initial_head(&receipt)
}

/// The CQK1 digest of the first roster entry.
fn member_key() -> Fallible<Hash> {
    let implementation = Roster::release_one()?.implementation;
    Ok(CommunityQuarantineKeyV1::new(target(), ENTRIES[0], &implementation)?.digest())
}

/// An initialized case whose member holds `ledger`.
fn case_with(ledger: QuarantineLedgerV1) -> Fallible<QuarantineCase> {
    let (roster, mut booted, material) = revoked_domain()?;
    let head = initialize_short(&roster, &mut booted)?;
    booted
        .world
        .domain
        .quarantine_index
        .insert(member_key()?, ledger);
    Ok(QuarantineCase {
        domain: booted,
        roster,
        material,
        head,
    })
}

/// A new `SetReason` over the ledger headed `head`.
fn run_set_reason(case: &mut QuarantineCase, head: Hash) -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let profile = profile_with_quarantine(&rows, case.domain.world.catalogue, EXPIRES)?;
    let claim = Claim {
        ledger: Some(head),
        ..claim(Basis::Artifact)
    };
    with_set_reason(
        &SEAL,
        case,
        &profile,
        &release_one(),
        claim,
        |world, metadata, context, call| {
            world
                .domain
                .set_quarantine_reason(&SEAL, context, &mut world.authority, metadata, call)
        },
    )?
    .map(|_receipt| ())
    .map_err(Into::into)
}

/// The horizon of the CQR1 the new `SetReason` sealed.
fn cqr1_horizon(case: &QuarantineCase) -> Fallible<u64> {
    let plain = records(case, CONTROL)?;
    let revision =
        CommunityQuarantineRevisionV1::from_canonical_cbor(&plain[8], &case.roster.implementation)?;
    Ok(revision.as_input().evidence_not_after_micros)
}

/// The CQR1 horizon of a new `SetReason` over `ledger`, under a profile whose
/// quarantine horizon is [`EXPIRES`].
fn horizon_after_set_reason(ledger: QuarantineLedgerV1) -> Fallible<u64> {
    let head = ledger.head;
    let mut case = case_with(ledger)?;
    run_set_reason(&mut case, head)?;
    cqr1_horizon(&case)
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
