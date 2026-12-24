use std::fmt::Debug;
use std::io::Write as _;

use pos_core::{EntityId, ErasureRecoveryLimitsV1, EventId, TimelineId};
use pos_store::StoreConfig;

use super::*;
use crate::executor::counterfactual::records::MemberStateV1;

const ROOMY: u64 = 10_000;
const NOBODY: u128 = u128::MAX;

fn must<T, E: Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|error| {
        drop(writeln!(
            std::io::stderr().lock(),
            "fixture failure: {error:?}"
        ));
        std::panic::resume_unwind(Box::new(format!("{error:?}")))
    })
}

fn host() -> ErasureExecutionHostV1 {
    must(ErasureExecutionHostV1::open_verified_empty(
        StoreConfig::Memory,
        ErasureRecoveryLimitsV1::compiled_maximum(),
    ))
}

fn append_event(
    host: &mut ErasureExecutionHostV1,
    event_type: &str,
    payload: Vec<u8>,
    cause: Option<EventId>,
) -> Event {
    let mut draft = EventDraft::new(
        EntityId::new(),
        Kind::new(event_type),
        CanonicalBytes::from_vec(payload),
    );
    draft.causation_id = cause;
    let mut commands = must(host.command_sender());
    let appended = must(commands.append(counterfactual_requests_timeline(), &[draft]));
    must(appended.into_iter().next().ok_or("no Event"))
}

fn opened_with_claim() -> (ErasureExecutionHostV1, Event) {
    let mut host = host();
    must(open_requests_timeline(&mut host));
    let claim = append_event(&mut host, REQUEST_EVENT_TYPE, vec![0xff], None);
    (host, claim)
}

fn marker_of(claim: &Event) -> TerminalMarkerV1 {
    TerminalMarkerV1 {
        claim_event_id: claim.id.inner(),
        state: MemberStateV1::Failed,
        code: Some("internal-safe-failure".to_owned()),
    }
}

fn event_ids(host: &mut ErasureExecutionHostV1) -> Vec<EventId> {
    let scan = must(scan_requests(host));
    scan.events.iter().map(|event| event.id).collect()
}

const fn outcome(answer: &MarkerAppendV1) -> (bool, EventId) {
    match answer {
        MarkerAppendV1::Appended(event) => (true, event.id),
        MarkerAppendV1::Existing(event) => (false, event.id),
    }
}

fn append_marker(host: &mut ErasureExecutionHostV1, marker: &TerminalMarkerV1) -> MarkerAppendV1 {
    must(append_terminal_marker(host, marker, ROOMY))
}

#[test]
fn the_identity_is_the_first_sixteen_bytes_of_the_derived_key() {
    let key = blake3::derive_key("pigloros gateway counterfactual requests timeline v1", &[]);
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&key[..16]);
    assert_eq!(
        counterfactual_requests_timeline(),
        TimelineId::from_ulid(Ulid::from_bytes(bytes))
    );
}

#[test]
fn the_names_are_the_wire_texts() {
    assert_eq!(REQUESTS_TIMELINE_NAME, "counterfactual-requests");
    assert_eq!(REQUEST_EVENT_TYPE, "counterfactual.request.v1");
    assert_eq!(TERMINAL_EVENT_TYPE, "counterfactual.terminal.v1");
}

#[test]
fn an_unrecorded_timeline_scans_empty_until_it_is_opened() {
    let mut host = host();
    let before = must(scan_requests(&mut host));
    assert!(!before.recorded);
    assert!(before.events.is_empty());
    must(open_requests_timeline(&mut host));
    must(open_requests_timeline(&mut host));
    let after = must(scan_requests(&mut host));
    assert!(after.recorded);
    assert!(after.events.is_empty());
}

#[test]
fn a_marker_is_appended_with_its_claims_entity_and_cause() {
    let (mut host, claim) = opened_with_claim();
    let marker = marker_of(&claim);
    let answer = append_marker(&mut host, &marker);
    let MarkerAppendV1::Appended(event) = answer else {
        std::panic::resume_unwind(Box::new("the marker was not appended"))
    };
    assert_eq!(event.event_type.as_str(), "counterfactual.terminal.v1");
    assert_eq!(event.entity, claim.entity);
    assert_eq!(event.causation_id, Some(claim.id));
    assert_eq!(
        event.payload.as_slice(),
        must(marker.to_payload()).as_slice()
    );
    assert_eq!(event_ids(&mut host), vec![claim.id, event.id]);
}

#[test]
fn a_claim_with_a_marker_gets_no_second_one() {
    let (mut host, claim) = opened_with_claim();
    let first = append_marker(&mut host, &marker_of(&claim));
    let other = TerminalMarkerV1 {
        state: MemberStateV1::Complete,
        code: None,
        ..marker_of(&claim)
    };
    let second = append_marker(&mut host, &other);
    let (appended, first_id) = outcome(&first);
    assert!(appended);
    assert_eq!(outcome(&second), (false, first_id));
    assert_eq!(event_ids(&mut host).len(), 2);
}

#[test]
fn the_first_of_two_stored_markers_is_the_existing_one() {
    let (mut host, claim) = opened_with_claim();
    let payload = must(marker_of(&claim).to_payload());
    let cause = Some(claim.id);
    let first = append_event(&mut host, TERMINAL_EVENT_TYPE, payload.clone(), cause);
    append_event(&mut host, TERMINAL_EVENT_TYPE, payload, cause);
    let answer = append_marker(&mut host, &marker_of(&claim));
    assert_eq!(outcome(&answer), (false, first.id));
    assert_eq!(event_ids(&mut host).len(), 3);
}

#[test]
fn a_retry_on_a_full_timeline_finds_the_existing_marker() {
    let (mut host, claim) = opened_with_claim();
    let first = append_marker(&mut host, &marker_of(&claim));
    let count = u64::try_from(event_ids(&mut host).len()).unwrap_or_default();
    let retry = must(append_terminal_marker(&mut host, &marker_of(&claim), count));
    assert_eq!(outcome(&retry), (false, outcome(&first).1));
    assert_eq!(event_ids(&mut host).len(), 2);
}

#[test]
fn another_claims_marker_does_not_end_this_claim() {
    let (mut host, claim) = opened_with_claim();
    let other = append_event(&mut host, REQUEST_EVENT_TYPE, vec![0xff], None);
    append_marker(&mut host, &marker_of(&other));
    let answer = append_marker(&mut host, &marker_of(&claim));
    assert!(outcome(&answer).0);
    assert_eq!(event_ids(&mut host).len(), 4);
}

#[test]
fn a_marker_needs_its_claim_on_the_timeline() {
    let (mut host, claim) = opened_with_claim();
    let stray = append_event(&mut host, "note", Vec::new(), None);
    let missing = TerminalMarkerV1 {
        claim_event_id: Ulid::from(NOBODY),
        ..marker_of(&claim)
    };
    let not_a_claim = TerminalMarkerV1 {
        claim_event_id: stray.id.inner(),
        ..marker_of(&claim)
    };
    for marker in [missing, not_a_claim] {
        assert_eq!(
            append_terminal_marker(&mut host, &marker, ROOMY),
            Err(RequestsErrorV1::ClaimMissing)
        );
    }
    assert_eq!(event_ids(&mut host).len(), 2);
}

#[test]
fn a_store_without_the_timeline_holds_no_claim() {
    let mut host = host();
    let marker = TerminalMarkerV1 {
        claim_event_id: Ulid::from(NOBODY),
        state: MemberStateV1::Failed,
        code: None,
    };
    assert_eq!(
        append_terminal_marker(&mut host, &marker, ROOMY),
        Err(RequestsErrorV1::ClaimMissing)
    );
}

#[test]
fn a_marker_outside_its_bounds_is_refused() {
    let mut host = host();
    let marker = TerminalMarkerV1 {
        claim_event_id: Ulid::from(NOBODY),
        state: MemberStateV1::Failed,
        code: Some("a".repeat(65)),
    };
    assert_eq!(
        append_terminal_marker(&mut host, &marker, ROOMY),
        Err(RequestsErrorV1::Record)
    );
}

#[test]
fn a_marker_that_would_pass_the_ceiling_is_not_appended() {
    let (mut host, claim) = opened_with_claim();
    assert_eq!(
        append_terminal_marker(&mut host, &marker_of(&claim), 1),
        Err(RequestsErrorV1::Full)
    );
    assert_eq!(event_ids(&mut host).len(), 1);
    let answer = must(append_terminal_marker(&mut host, &marker_of(&claim), 2));
    assert!(outcome(&answer).0);
}

#[test]
fn a_scan_reads_events_up_to_the_record_bounds() {
    let (mut host, _) = opened_with_claim();
    let longest = "x".repeat(TERMINAL_EVENT_TYPE.len());
    append_event(&mut host, &longest, vec![0; MAX_RECORD_BYTES], None);
    assert_eq!(event_ids(&mut host).len(), 2);
}

#[test]
fn a_scan_refuses_a_payload_over_the_record_bound() {
    let (mut host, _) = opened_with_claim();
    append_event(&mut host, "note", vec![0; MAX_RECORD_BYTES + 1], None);
    assert!(matches!(
        scan_requests(&mut host),
        Err(RequestsErrorV1::Read(_))
    ));
}

#[test]
fn a_scan_refuses_an_event_type_over_the_bound() {
    let (mut host, _) = opened_with_claim();
    let over_type = "x".repeat(TERMINAL_EVENT_TYPE.len() + 1);
    append_event(&mut host, &over_type, Vec::new(), None);
    assert!(matches!(
        scan_requests(&mut host),
        Err(RequestsErrorV1::Read(_))
    ));
}

#[test]
fn host_and_read_failures_convert_into_their_own_variants() {
    let stale = ErasureHostErrorV1::StaleGeneration;
    assert_eq!(RequestsErrorV1::from(stale), RequestsErrorV1::Host(stale));
    let read = ConsentSnapshotReadErrorV1::Read(stale);
    assert_eq!(RequestsErrorV1::from(read), RequestsErrorV1::Read(read));
}
