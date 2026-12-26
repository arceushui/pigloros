//! Public seam of the authenticated current-TPS1 read on the #448
//! deployment trust state store (ADR-136 §4: Gateway consumption of the
//! profile's TPS1 anchor).
#![cfg(all(feature = "sqlite", target_os = "linux"))]

use ed25519_dalek::{Signer, SigningKey};
use pos_conformance::{
    DeploymentAnchorV1, DeploymentScopeV1, DeploymentTupleV1, TrustPolicySnapshotV1,
};
use pos_store::trust_policy_registry::{
    tps1_signed_by_operator_v1, DeploymentClockV1, DeploymentTrustPolicyRegistryV1,
    GatewayEpf1TrustRequestV1, OperatorReleaseTrustV1, TrustPolicyRegistryErrorV1,
};
use std::path::Path;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn operator() -> SigningKey {
    SigningKey::from_bytes(&[41; 32])
}

fn signed(mut snapshot: TrustPolicySnapshotV1) -> TestResult<Vec<u8>> {
    let message = snapshot.operator_signature_message_v1()?;
    snapshot.operator_signature = operator().sign(&message).to_bytes();
    Ok(snapshot.to_canonical_cbor()?)
}

fn genesis_snapshot(expiry: &str) -> TestResult<TrustPolicySnapshotV1> {
    let bytes = pos_conformance::draft_trust_policy_snapshot_bytes_v1()?;
    let mut snapshot = TrustPolicySnapshotV1::from_canonical_cbor(&bytes)?;
    expiry.clone_into(&mut snapshot.offline_valid_through);
    Ok(snapshot)
}

fn release(snapshot: &TrustPolicySnapshotV1, genesis: &[u8]) -> OperatorReleaseTrustV1 {
    OperatorReleaseTrustV1::new(
        snapshot.policy_id.clone(),
        operator().verifying_key().to_bytes(),
        *blake3::hash(genesis).as_bytes(),
        DeploymentClockV1::Local,
    )
}

fn provisioned(path: &Path, expiry: &str) -> TestResult<(TrustPolicySnapshotV1, Vec<u8>)> {
    let snapshot = genesis_snapshot(expiry)?;
    let genesis = signed(snapshot.clone())?;
    DeploymentTrustPolicyRegistryV1::provision_explicit(
        path,
        &release(&snapshot, &genesis),
        &genesis,
    )?;
    Ok((snapshot, genesis))
}

#[test]
fn current_trust_policy_returns_the_exact_authenticated_genesis() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("trust.db");
    let (snapshot, genesis) = provisioned(&path, "9999-11-15T12:30:45Z")?;
    let registry =
        DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
    let current = registry.current_trust_policy()?;
    assert_eq!(current.bytes(), genesis.as_slice());
    assert_eq!(current.digest(), *blake3::hash(&genesis).as_bytes());
    assert_eq!(
        current.snapshot().to_canonical_cbor()?,
        TrustPolicySnapshotV1::from_canonical_cbor(&genesis)?.to_canonical_cbor()?
    );
    assert_eq!(current.snapshot().epoch, 1);
    // 9999-11-15T12:30:45Z.
    assert_eq!(current.expiry(), 253_398_285_045);
    Ok(())
}

#[test]
fn current_trust_policy_refuses_a_replaced_state_file() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("trust.db");
    let (snapshot, genesis) = provisioned(&path, "9999-12-31T23:59:59Z")?;
    let registry =
        DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
    let moved = directory.path().join("moved.db");
    std::fs::rename(&path, &moved)?;
    std::fs::copy(&moved, &path)?;
    assert_eq!(
        registry.current_trust_policy().err(),
        Some(TrustPolicyRegistryErrorV1::CorruptState)
    );
    Ok(())
}

#[test]
fn current_trust_policy_refuses_state_that_no_longer_authenticates() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("trust.db");
    let (snapshot, genesis) = provisioned(&path, "9999-12-31T23:59:59Z")?;
    let registry =
        DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
    let mut forged = TrustPolicySnapshotV1::from_canonical_cbor(&genesis)?;
    forged.operator_signature = [7; 64];
    rewrite_state(&path, &forged.to_canonical_cbor()?)?;
    assert_eq!(
        registry.current_trust_policy().err(),
        Some(TrustPolicyRegistryErrorV1::CorruptState)
    );
    Ok(())
}

#[test]
fn current_trust_policy_refuses_a_signed_expiry_that_is_not_a_utc_time() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("trust.db");
    let (snapshot, genesis) = provisioned(&path, "9999-12-31T23:59:59Z")?;
    let registry =
        DeploymentTrustPolicyRegistryV1::open_current(&path, release(&snapshot, &genesis))?;
    // The TPS1 codec accepts any bounded expiry text; only the registry's
    // UTC reading refuses February 30.
    let unreadable = signed(genesis_snapshot("2026-02-30T00:00:00Z")?)?;
    rewrite_state(&path, &unreadable)?;
    assert_eq!(
        registry.current_trust_policy().err(),
        Some(TrustPolicyRegistryErrorV1::CorruptState)
    );
    Ok(())
}

#[test]
fn retained_tps1_is_checked_against_the_pinned_operator_key() -> TestResult {
    let genesis = signed(genesis_snapshot("9999-12-31T23:59:59Z")?)?;
    let operator_key = operator().verifying_key().to_bytes();
    assert!(tps1_signed_by_operator_v1(&genesis, &operator_key));
    // The release pins exactly this key.
    let snapshot = genesis_snapshot("9999-12-31T23:59:59Z")?;
    assert_eq!(
        release(&snapshot, &genesis).operator_public_key(),
        operator_key
    );
    // Another operator key, a forged signature or bytes that are not a
    // canonical TPS1 are refused.
    let other_key = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
    assert!(!tps1_signed_by_operator_v1(&genesis, &other_key));
    let mut forged = TrustPolicySnapshotV1::from_canonical_cbor(&genesis)?;
    forged.operator_signature = [7; 64];
    assert!(!tps1_signed_by_operator_v1(
        &forged.to_canonical_cbor()?,
        &operator_key
    ));
    assert!(!tps1_signed_by_operator_v1(b"not a TPS1", &operator_key));
    Ok(())
}

const AIR_GAPPED_ID: &str = "live-air-gapped-v1";

fn tuple<'a>(
    profile_id: &'a str,
    scope: DeploymentScopeV1,
    policy_id: &'a str,
    genesis: &[u8],
) -> DeploymentTupleV1<'a> {
    DeploymentTupleV1 {
        profile_id,
        scope,
        epf1: &[],
        source_tree_id: &[7; 20],
        anchor: DeploymentAnchorV1 {
            policy_id,
            operator_key: operator().verifying_key().to_bytes(),
            genesis_tps1_digest: *blake3::hash(genesis).as_bytes(),
        },
    }
}

fn air_gapped_release(
    snapshot: &TrustPolicySnapshotV1,
    genesis: &[u8],
    drift_margin_seconds: u64,
) -> TestResult<OperatorReleaseTrustV1> {
    let tuples = [tuple(
        AIR_GAPPED_ID,
        DeploymentScopeV1::AirGapped,
        &snapshot.policy_id,
        genesis,
    )];
    OperatorReleaseTrustV1::select(
        &tuples,
        AIR_GAPPED_ID,
        DeploymentClockV1::AirGapped {
            drift_margin_seconds,
        },
    )
    .ok_or_else(|| "the table has the Air-Gapped tuple".into())
}

fn admit(
    path: &Path,
    release: OperatorReleaseTrustV1,
    snapshot: &TrustPolicySnapshotV1,
    tps1: &[u8],
) -> TestResult<Option<TrustPolicyRegistryErrorV1>> {
    let profile = pos_conformance::draft_execution_profile_bytes_v1("deterministic-local-v1")?;
    let mut registry = DeploymentTrustPolicyRegistryV1::open_current(path, release)?;
    Ok(registry
        .with_admitted_epf1(
            tps1,
            GatewayEpf1TrustRequestV1 {
                exact_epf1: &profile,
                signing_key_id: &snapshot.trust_roots[0].key_id,
                signing_root_version: snapshot.trust_roots[0].root_version,
            },
            |_| Ok(()),
        )
        .err())
}

fn stored_mark(path: &Path) -> TestResult<i64> {
    Ok(rusqlite::Connection::open(path)?.query_row(
        "SELECT utc_high_water FROM deployment_trust_state",
        [],
        |row| row.get(0),
    )?)
}

#[test]
fn each_scope_opens_only_its_own_trust_state() -> TestResult {
    let directory = tempfile::tempdir()?;
    let local_path = directory.path().join("local.db");
    let air_gapped_path = directory.path().join("air-gapped.db");
    let (snapshot, local_genesis) = provisioned(&local_path, "9999-12-31T23:59:58Z")?;
    let (_, air_gapped_genesis) = provisioned(&air_gapped_path, "9999-12-31T23:59:59Z")?;
    let policy_id = snapshot.policy_id.as_str();
    let tuples = [
        tuple(
            "replay-v1",
            DeploymentScopeV1::Local,
            policy_id,
            &local_genesis,
        ),
        tuple(
            "replay-v1",
            DeploymentScopeV1::AirGapped,
            policy_id,
            &air_gapped_genesis,
        ),
        tuple(
            AIR_GAPPED_ID,
            DeploymentScopeV1::AirGapped,
            policy_id,
            &air_gapped_genesis,
        ),
    ];
    let air_gapped_clock = DeploymentClockV1::AirGapped {
        drift_margin_seconds: 60,
    };
    for (clock, own, other) in [
        (DeploymentClockV1::Local, &local_path, &air_gapped_path),
        (air_gapped_clock, &air_gapped_path, &local_path),
    ] {
        let select = || {
            OperatorReleaseTrustV1::select(&tuples, "replay-v1", clock)
                .ok_or("both scopes have a replay tuple")
        };
        assert!(DeploymentTrustPolicyRegistryV1::open_current(own, select()?).is_ok());
        assert_eq!(
            DeploymentTrustPolicyRegistryV1::open_current(other, select()?).err(),
            Some(TrustPolicyRegistryErrorV1::CorruptState)
        );
    }
    assert!(
        OperatorReleaseTrustV1::select(&tuples, AIR_GAPPED_ID, DeploymentClockV1::Local).is_none()
    );
    assert!(OperatorReleaseTrustV1::select(&tuples, "absent-v1", air_gapped_clock).is_none());
    Ok(())
}

#[test]
fn a_table_that_breaks_the_key_or_anchor_rules_selects_nothing() -> TestResult {
    let snapshot = genesis_snapshot("9999-12-31T23:59:59Z")?;
    let policy_id = snapshot.policy_id.as_str();
    let local = |genesis| tuple("replay-v1", DeploymentScopeV1::Local, policy_id, genesis);
    let live = |genesis| {
        tuple(
            "live-local-v1",
            DeploymentScopeV1::Local,
            policy_id,
            genesis,
        )
    };
    let air_gapped = |genesis| {
        tuple(
            "replay-v1",
            DeploymentScopeV1::AirGapped,
            policy_id,
            genesis,
        )
    };
    let selects = |tuples: &[DeploymentTupleV1<'_>], profile_id| {
        OperatorReleaseTrustV1::select(tuples, profile_id, DeploymentClockV1::Local).is_some()
    };
    assert!(selects(
        &[local(b"a"), live(b"a"), air_gapped(b"b")],
        "replay-v1"
    ));
    assert!(!selects(&[local(b"a")], "live-local-v1"));
    assert!(!selects(&[local(b"a"), local(b"a")], "replay-v1"));
    assert!(!selects(&[local(b"a"), live(b"b")], "replay-v1"));
    assert!(!selects(&[local(b"a"), air_gapped(b"a")], "replay-v1"));
    let misplaced = tuple(AIR_GAPPED_ID, DeploymentScopeV1::Local, policy_id, b"a");
    assert!(!selects(&[misplaced], AIR_GAPPED_ID));
    Ok(())
}

#[test]
fn a_clock_behind_the_mark_denies_until_an_audited_reset() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("trust.db");
    let (snapshot, genesis) = provisioned(&path, "9999-12-31T23:59:59Z")?;
    let release = || air_gapped_release(&snapshot, &genesis, 60);
    assert_eq!(admit(&path, release()?, &snapshot, &genesis)?, None);
    let admitted_at = stored_mark(&path)?;
    assert!(admitted_at > 0);

    let connection = rusqlite::Connection::open(&path)?;
    connection.execute(
        "UPDATE deployment_trust_state SET utc_high_water = ?1",
        [i64::MAX],
    )?;
    assert_eq!(
        admit(&path, release()?, &snapshot, &genesis)?,
        Some(TrustPolicyRegistryErrorV1::TrustedTimeRegressed)
    );
    assert_eq!(stored_mark(&path)?, i64::MAX);

    DeploymentTrustPolicyRegistryV1::reset_clock_explicit(&path, release()?)?;
    let reset_to = stored_mark(&path)?;
    assert!((admitted_at..i64::MAX).contains(&reset_to));
    let actions: Vec<String> = connection
        .prepare("SELECT action FROM deployment_trust_audit ORDER BY sequence")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    assert_eq!(actions, ["operator-genesis", "operator-clock-reset"]);
    assert_eq!(admit(&path, release()?, &snapshot, &genesis)?, None);
    Ok(())
}

#[test]
fn the_drift_margin_denies_before_expiry_without_changing_state() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("trust.db");
    let (snapshot, genesis) = provisioned(&path, "9999-12-31T23:59:59Z")?;
    let release = air_gapped_release(&snapshot, &genesis, u64::MAX)?;
    assert_eq!(
        admit(&path, release, &snapshot, &genesis)?,
        Some(TrustPolicyRegistryErrorV1::Expired)
    );
    assert_eq!(stored_mark(&path)?, 0);
    Ok(())
}

#[test]
fn a_clock_reset_refuses_missing_foreign_and_unwritable_state() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("trust.db");
    let (snapshot, genesis) = provisioned(&path, "9999-12-31T23:59:59Z")?;
    assert_eq!(
        DeploymentTrustPolicyRegistryV1::reset_clock_explicit(
            &directory.path().join("absent.db"),
            release(&snapshot, &genesis)
        ),
        Err(TrustPolicyRegistryErrorV1::MissingState)
    );
    assert_eq!(
        DeploymentTrustPolicyRegistryV1::reset_clock_explicit(
            &path,
            release(&snapshot, b"another genesis")
        ),
        Err(TrustPolicyRegistryErrorV1::CorruptState)
    );
    rusqlite::Connection::open(&path)?.execute_batch(
        "CREATE TRIGGER deny_audit BEFORE INSERT ON deployment_trust_audit
         BEGIN SELECT RAISE(ABORT, 'denied'); END;",
    )?;
    assert_eq!(
        DeploymentTrustPolicyRegistryV1::reset_clock_explicit(
            &path,
            air_gapped_release(&snapshot, &genesis, 60)?
        ),
        Err(TrustPolicyRegistryErrorV1::StorageUnavailable)
    );
    assert_eq!(stored_mark(&path)?, 0);
    Ok(())
}

/// Replace the stored TPS1 bytes while keeping the state row and its latest
/// audit row self-consistent, as an operator editing the file would.
fn rewrite_state(path: &Path, bytes: &[u8]) -> TestResult {
    let digest = blake3::hash(bytes);
    let connection = rusqlite::Connection::open(path)?;
    connection.execute(
        "UPDATE deployment_trust_state SET full_digest = ?1, exact_bytes = ?2 WHERE singleton = 1",
        rusqlite::params![digest.as_bytes().as_slice(), bytes],
    )?;
    connection.execute(
        "UPDATE deployment_trust_audit SET full_digest = ?1",
        rusqlite::params![digest.as_bytes().as_slice()],
    )?;
    Ok(())
}

#[test]
fn an_operator_advance_installs_the_signed_successor() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("trust.db");
    let (mut successor, genesis) = provisioned(&path, "9999-12-31T23:59:59Z")?;
    let anchor = release(&successor, &genesis);
    successor.epoch = 2;
    successor.previous_snapshot_digest = Some(*blake3::hash(&genesis).as_bytes());
    let tps1 = signed(successor)?;
    let mut registry = DeploymentTrustPolicyRegistryV1::open_current(&path, anchor)?;
    assert_eq!(registry.advance_explicit(&tps1), Ok(2));
    assert_eq!(registry.current_trust_policy()?.bytes(), tps1.as_slice());
    Ok(())
}
