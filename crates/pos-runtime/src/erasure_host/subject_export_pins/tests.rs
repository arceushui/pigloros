//! The key pins of an export build, on a real host over either store.

use std::num::NonZeroU64;
#[cfg(target_os = "linux")]
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use pos_core::{
    EntityId, ErasureHostErrorV1, ErasureRecoveryLimitsV1, ErasureReferenceV1, ExportSealDraftV1,
    ExportSealErrorV1, GatewayModeBindingHostV1, GatewayModeBindingPortV1, GatewayModeProfileRefV1,
    GatewayRevisionDraftV1, GatewayRevisionErrorV1, GatewayRevisionIdempotencyV1,
    GatewayRevisionKeyV1, GatewayRevisionKindV1, TimelineId,
};
use pos_store::memory::MemoryStore;
use pos_store::StoreConfig;

use super::{ExportPersonKeyV1, ExportRevisionRowV1};
use crate::erasure_host::{ErasureExecutionHostV1, ErasureReadSenderV1};

fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| std::panic::resume_unwind(Box::new(format!("{error:?}"))))
}

const SEAL: [u8; 16] = [7; 16];

fn revision_key(number: u8) -> GatewayRevisionKeyV1 {
    GatewayRevisionKeyV1::new(
        GatewayRevisionKindV1::Preference,
        [number; 16],
        NonZeroU64::MIN,
    )
}

fn draft(subject: EntityId) -> GatewayRevisionDraftV1 {
    ok(GatewayRevisionDraftV1::try_new(
        GatewayRevisionIdempotencyV1::new(
            [9; 16],
            GatewayRevisionKindV1::Preference,
            [1; 32],
            [3; 32],
        ),
        [1; 16],
        None,
        subject,
        [5; 32],
        vec![1; 4],
    ))
}

/// A host over a memory store that is bound to a Gateway mode, as a revision
/// commit needs.
fn mode_bound_host() -> ErasureExecutionHostV1 {
    let mut store = MemoryStore::new().without_erasure_gate();
    let profile = ok(GatewayModeProfileRefV1::try_new(
        "gateway-mode-local-v1",
        [1; 32],
    ));
    let permit = GatewayModeBindingHostV1::new().authorize_bind(profile);
    ok(GatewayModeBindingPortV1::bind_empty_store_mode(
        &mut store, permit,
    ));
    ok(ErasureExecutionHostV1::recover_verified_empty_gateway(
        Box::new(store),
        4,
    ))
}

fn timeline_key(
    host: &mut ErasureExecutionHostV1,
    timeline: TimelineId,
) -> Result<Option<ExportPersonKeyV1>, ErasureHostErrorV1> {
    ok(host.read_sender()).export_timeline_key(timeline)
}

fn revision_row(
    host: &mut ErasureExecutionHostV1,
    number: u8,
) -> Result<ExportRevisionRowV1, GatewayRevisionErrorV1> {
    ok(host.read_sender()).export_revision_row(revision_key(number))
}

fn seal_key(
    host: &mut ErasureExecutionHostV1,
    subject: EntityId,
) -> Result<Option<ExportPersonKeyV1>, ExportSealErrorV1> {
    ok(host.read_sender()).export_seal_key(SEAL, subject)
}

#[test]
fn the_pins_of_each_row_name_its_person_and_whether_the_key_is_active() {
    let mut host = mode_bound_host();
    let person = EntityId::new();
    ok(host.assign_test_person_key(person));
    let mut commands = ok(host.command_sender());
    let owned = ok(commands.create_owned_timeline("owned", person)).meta.id;
    let unowned = ok(commands.create_timeline("unowned")).meta.id;
    assert_eq!(seal_key(&mut host, person), Ok(None));
    assert_eq!(revision_row(&mut host, 1), Ok(ExportRevisionRowV1::Missing));
    let mut commands = ok(host.command_sender());
    ok(ok(commands.with_gateway_revisions(|port| {
        port.commit_gateway_revision(draft(person))
    })));
    let seal = ok(ExportSealDraftV1::try_new(SEAL, person, vec![1, 2, 3]));
    ok(ok(
        commands.with_export_seals(|port| port.commit_export_seal(seal))
    ));

    for active in [true, false] {
        if !active {
            ok(host.pend_test_person_key(person));
        }
        let key = ExportPersonKeyV1 { person, active };
        assert_eq!(timeline_key(&mut host, owned), Ok(Some(key)));
        assert_eq!(timeline_key(&mut host, unowned), Ok(None));
        assert_eq!(
            revision_row(&mut host, 1),
            Ok(ExportRevisionRowV1::Sealed(key))
        );
        assert_eq!(seal_key(&mut host, person), Ok(Some(key)));
    }
}

#[test]
fn a_timeline_key_is_pinned_over_a_sqlite_store() {
    let mut host = ok(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::SqliteInMemory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ));
    let person = EntityId::new();
    ok(host.assign_test_person_key(person));
    let owned = ok(ok(host.command_sender()).create_owned_timeline("owned", person))
        .meta
        .id;
    let key = ExportPersonKeyV1 {
        person,
        active: true,
    };
    assert_eq!(timeline_key(&mut host, owned), Ok(Some(key)));
}

#[test]
fn a_stale_sender_pins_no_timeline_key() {
    let mut host = mode_bound_host();
    let mut stale = ErasureReadSenderV1 {
        host: &mut host,
        generation: ErasureReferenceV1::from_digest([129; 32]),
    };
    assert_eq!(
        stale.export_timeline_key(TimelineId::new()),
        Err(ErasureHostErrorV1::StaleGeneration)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_key_step_reaches_the_holder_of_a_timeline_or_of_a_person() {
    let host = mode_bound_host();
    let (timeline, person) = (TimelineId::new(), EntityId::new());
    let stop = Arc::new(AtomicBool::new(false));
    assert!(!host.stop_opened_data_for_test(&[timeline], person));
    let hold = host.hold_opened_data(timeline, Arc::clone(&stop));
    assert!(host.stop_opened_data_for_test(&[timeline], person));
    assert!(stop.load(Ordering::SeqCst));
    drop(hold);
    assert!(!host.stop_opened_data_for_test(&[timeline], person));
    let hold = host.hold_opened_person_data(person, stop);
    assert!(host.stop_opened_data_for_test(&[], person));
    drop(hold);
}

#[test]
fn a_lifted_freeze_reads_the_timeline_again() {
    let mut host = mode_bound_host();
    let timeline = ok(ok(host.command_sender()).create_timeline("frozen"))
        .meta
        .id;
    host.freeze_timeline_for_test(timeline);
    assert!(host.read_fenced(|reads| reads.timeline(timeline)).is_err());
    host.lift_timeline_freeze_for_test(timeline);
    assert!(host.read_fenced(|reads| reads.timeline(timeline)).is_ok());
}
