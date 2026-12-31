use std::sync::Arc;

use pos_core::{
    CanonicalBytes, CoreError, EntityId, ErasureContainmentGateV1, Event, EventDraft, EventStore,
    Kind, SeqRange, ServedPersonKeysPortV1, Signature, TimelineMeta,
};

use super::is_unused;
use crate::person_seal_test_support::TestPersonKeyServiceV1;
use crate::sqlite::composition_fallback_registry_schema as fallback_schema;
use crate::sqlite::plugin_trust_registry_schema as trust_schema;
use crate::sqlite::recipient_owner::{
    ensure_recipient_custody_tables, ensure_recipient_export_catalog,
};
use crate::sqlite::{SqliteStore, SIGNED_ON_OWNED};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Sealed when the row belongs to an owned Timeline.
const ENCRYPTED: &[(&str, &str)] = &[
    (
        "counterfactual_artifacts",
        "fork_id artifact_digest generation sealed key_person key_epoch",
    ),
    (
        "counterfactual_dependency_commit_ranges",
        "timeline_id tick first_seq last_seq",
    ),
    (
        "counterfactual_dependency_edge_blocks",
        "timeline_id generation record_tick block sealed",
    ),
    (
        "counterfactual_dependency_event_nodes",
        "timeline_id seq tick artifact_digest key_person key_epoch",
    ),
    (
        "counterfactual_dependency_fold_heads",
        "timeline_id tick scanned_through sealed key_person key_epoch",
    ),
    (
        "counterfactual_dependency_nodes",
        "timeline_id generation tick scheduler_position owner_id output_ordinal schema_id artifact_digest class origin sealed record_tick record_position first_edge edge_count",
    ),
    (
        "counterfactual_dependency_record_chain",
        "timeline_id tick sealed key_person key_epoch",
    ),
    (
        "counterfactual_dependency_records",
        "timeline_id generation record_tick node_count edge_count input_count salt key_person key_epoch",
    ),
    (
        "counterfactual_dependency_segment_frontiers",
        "timeline_id segment_index opening_tick sealed key_person key_epoch",
    ),
    (
        "counterfactual_dependency_segment_seals",
        "timeline_id segment_index first_tick last_tick node_count edge_count input_count chain_from_tick sealed key_person key_epoch",
    ),
    (
        "counterfactual_forks",
        "fork_id generation trust_epoch revocation_epoch erasure_epoch sealed key_person key_epoch",
    ),
    (
        "counterfactual_generations",
        "fork_id generation first_tick first_tick_head trust_epoch revocation_epoch erasure_epoch sealed key_person key_epoch",
    ),
    (
        "counterfactual_quarantine",
        "fork_id generation kind artifact_digest key_person key_epoch",
    ),
    (
        "events",
        "timeline_id seq event_id entity_id event_type payload wall_time causation_id correlation_id schema_version payload_hash signature signature_owner_id signature_role signature_epoch origin_timeline_id origin_logical_seq sealed key_person key_epoch",
    ),
    (
        "fork_append_operations",
        "operation_id child_id local_seq event_id fop1_cbor sealed key_person key_epoch",
    ),
    (
        "fork_intervention_admissions",
        "event_id fia1_cbor sealed key_person key_epoch",
    ),
    (
        "gateway_export_seals",
        "seal_id subject content",
    ),
    (
        "gateway_revisions",
        "kind resource_id revision subject digest principal_id mode_profile_id mode_profile_digest binding_epoch content",
    ),
    (
        "geographic_admission_dedup",
        "fingerprint timeline_id intent event_id expires_at sealed key_person key_epoch",
    ),
    (
        "pipeline_admission_receipts",
        "dedup_key timeline_id scope_key first_local_seq event_count expires_at sealed key_person key_epoch",
    ),
    (
        "resident_records",
        "kind record_key record",
    ),
];

/// Ids, counters, times, states, public settings and random values.
const CLEAR: &[(&str, &str)] = &[
    (
        "append_identities",
        "dedup_key scope_key event_id expires_at",
    ),
    (
        "consent_revocation_journal",
        "journal_seq operation_id generation timeline_id subject_id grantee_id grant_seq requested_fence binding_digest state abort_reason event_id",
    ),
    (
        "counterfactual_fork_tombstones",
        "fork_id generation_floor",
    ),
    (
        "counterfactual_purge_fence",
        "fork_id",
    ),
    (
        "erasure_administrative_resolutions",
        "request_digest ordinal reference_digest",
    ),
    (
        "erasure_admissions",
        "singleton closed",
    ),
    (
        "erasure_attempt_pages",
        "request_digest ordinal reference_digest",
    ),
    (
        "erasure_effects",
        "manifest_digest effect_digest subject_digest effect_cbor",
    ),
    (
        "erasure_evidence",
        "reference_digest object_cbor",
    ),
    (
        "erasure_fence_rows",
        "timeline_id erasure_request_id lifecycle_code",
    ),
    (
        "erasure_fork_admissions",
        "operation_digest binding_digest expected_generation child_scope child_id child_name child_mode parent_id fork_seq owner_id successor_generation receipt_digest",
    ),
    (
        "erasure_fork_recovery_proofs",
        "operation_digest proof_digest proof_cbor",
    ),
    (
        "erasure_records",
        "request_digest manifest_digest manifest_cbor",
    ),
    (
        "erasure_recovery_errors",
        "request_digest error_digest",
    ),
    (
        "erasure_redaction_generation",
        "singleton generation",
    ),
    (
        "erasure_retained_objects",
        "reference_digest tag",
    ),
    (
        "erasure_scope_nodes",
        "request_digest ordinal reference_digest",
    ),
    (
        "erasure_states",
        "state_digest request_digest state_cbor",
    ),
    (
        "erasure_store_identity",
        "singleton identity",
    ),
    (
        "fork_admission_authority",
        "singleton fah1_cbor last_authority_wall_time",
    ),
    (
        "fork_admission_operations",
        "kind operation_id evidence_digest commitment result_digest child_id",
    ),
    (
        "fork_admissions",
        "child_id far1_cbor",
    ),
    (
        "fork_classifier_registrations",
        "operation_id child_id fcr1_cbor",
    ),
    (
        "fork_classifier_sources",
        "descriptor_hash registrar_identifier fcs1_cbor",
    ),
    (
        "fork_classifier_tables",
        "child_id fct1_digest fct1_cbor",
    ),
    (
        "fork_delivery_fence_counter",
        "id last_fence",
    ),
    (
        "fork_delivery_journal",
        "host_request_id kind operation_id state owner_fence",
    ),
    (
        "fork_event_origins",
        "event_id eor1_cbor",
    ),
    (
        "fork_principal_owner_bindings",
        "operation_id principal_digest pob1_cbor",
    ),
    (
        "gateway_consent_lease",
        "singleton format_version generation",
    ),
    (
        "geographic_admission_links",
        "timeline_id event_id event_seq snapshot_cbor",
    ),
    (
        "geographic_admission_snapshots",
        "event_id snapshot_cbor",
    ),
    (
        "geographic_presence",
        "timeline_id has_evidence",
    ),
    (
        "owntracks_enrollment",
        "singleton state_cbor",
    ),
    (
        "pending_append_identity_cleanup",
        "scope_key",
    ),
    (
        "pipeline_admission_fences",
        "timeline_id fence_bytes",
    ),
    (
        "timeline_owners",
        "timeline_id owner_id key_epoch",
    ),
    (
        "timelines",
        "id name mode parent_id fork_seq head_seq chain_head",
    ),
];

/// The host's own, with nothing about what a person does.
const HOST: &[(&str, &str)] = &[
    (
        "authority_denials",
        "sequence evidence",
    ),
    (
        "authority_state",
        "singleton schema_version state_cbor",
    ),
    (
        "composition_fallback_entries",
        "scope timeline entry_key tenure_ordinal effective_digest chain_position",
    ),
    (
        "composition_fallback_ledger",
        "scope timeline row_seq kind entity state_revision policy_digest request_digest declared_digest conformance_digest entry_key closing_tenure_ordinal activation_ordinal tick event_id event_seq event_payload_digest",
    ),
    (
        "composition_fallback_policies",
        "policy_digest policy_bytes",
    ),
    (
        "composition_fallback_rows",
        "scope timeline entity state_revision policy_digest activation_ordinal",
    ),
    (
        "deployment_trust_audit",
        "sequence action epoch full_digest",
    ),
    (
        "deployment_trust_state",
        "singleton policy_id epoch full_digest exact_bytes genesis_digest utc_high_water",
    ),
    (
        "fork_attribution_issuer_policies",
        "policy_digest generation fip1_cbor",
    ),
    (
        "fork_attribution_issuer_policy_floor",
        "singleton scope generation policy_digest",
    ),
    (
        "gateway_mode_binding",
        "singleton binding_epoch profile_id profile_digest",
    ),
    (
        "gateway_mode_binding_history",
        "binding_epoch profile_id profile_digest kind",
    ),
    (
        "gateway_mode_commit_epochs",
        "timeline_id first_local_seq last_local_seq binding_epoch",
    ),
    (
        "gateway_revision_requests",
        "principal_id kind key_digest resource_id revision request_digest",
    ),
    (
        "gateway_revision_tombstones",
        "kind resource_id revision subject digest",
    ),
    (
        "key_registry",
        "singleton state_cbor",
    ),
    (
        "manifest_owner_admission_members",
        "owner_id configuration_generation timeline_id scope kind native_digest",
    ),
    (
        "manifest_owner_admission_operations",
        "owner_id operation_id request_digest configuration_generation inventory_generation receipt_count receipt_set_digest",
    ),
    (
        "manifest_owner_admission_read_limits",
        "owner_id configuration_generation max_node_visits max_native_bytes max_combined_depth",
    ),
    (
        "manifest_owner_admission_state",
        "owner_id configuration_generation previous_visible_lcq1_hash inventory_generation",
    ),
    (
        "manifest_owner_admissions",
        "owner_id configuration_generation timeline_id scope wcs1_hash catalog_cbor wcs1_cbor binding_cbor receipt_cbor operation_id expected_inventory_generation resulting_inventory_generation",
    ),
    (
        "manifest_owner_member_leaves",
        "scope kind native_digest leaf_cbor native_bytes",
    ),
    (
        "manifest_owner_policy_copies",
        "owner_id configuration_generation timeline_id plugin_id eop1_bytes eop1_leaf_cbor opc1_bytes opc1_leaf_cbor",
    ),
    (
        "manifest_owner_scope_leases",
        "owner_id configuration_generation timeline_id rtp1_bytes rls1_bytes",
    ),
    (
        "plugin_trust_active",
        "scope plugin_id pmf1_digest release_digest event_timeline event_id event_seq event_type event_schema_version event_payload_digest event_origin_logical_seq",
    ),
    (
        "plugin_trust_decisions",
        "scope pmf1_digest plugin_id release_digest previous_release_digest tps1_digest tps1_epoch tps1_effective_position ptr1_version ptr1_digest prv1_epoch prv1_digest trusted_utc tick event_timeline event_id event_seq event_type event_schema_version event_payload_digest event_origin_logical_seq",
    ),
    (
        "plugin_trust_ledger",
        "scope row_seq kind tps1_digest tps1_epoch tps1_effective_position ptr1_version ptr1_digest prv1_epoch prv1_digest trusted_utc tick plugin_id pmf1_digest release_digest previous_release_digest previous_active_pmf1_digest event_timeline event_id event_seq event_type event_schema_version event_payload_digest event_origin_logical_seq",
    ),
    (
        "plugin_trust_scopes",
        "scope anchor_ptr1_genesis_digest anchor_operator_key anchor_operator_role anchor_genesis_tps1_digest tps1_epoch tps1_digest tps1_effective_position tps1_bytes ptr1_version ptr1_digest prv1_epoch prv1_digest highest_trusted_utc",
    ),
    (
        "trusted_clock_high_water",
        "singleton format_version clock_domain high_water_micros reserved_until_micros reservation_seq",
    ),
    (
        "trusted_clock_overrun_acknowledgements",
        "ack_seq acknowledged_overrun_count operator_principal_digest authorization_provenance_digest trust_revision_digest acknowledged_at_micros reason_code",
    ),
    (
        "trusted_clock_overrun_latch",
        "singleton format_version latched overrun_count last_overrun_reservation last_overrun_kind last_overrun_at_micros",
    ),
];

/// Not written at launch for a person.
const UNUSED: &[(&str, &str)] = &[
    (
        "adapter_recording_calls",
        "owner_reference run_operation_id global_call_index plugin_id per_plugin_call_index invocation_cbor idempotency_key reserved_at_micros output_bytes",
    ),
    (
        "adapter_recording_sessions",
        "owner_reference run_operation_id world_handle_cbor admission_cbor state transcript_cbor",
    ),
    (
        "artifact_registration_operations",
        "owner_id operation_id root_registration_address",
    ),
    (
        "artifact_registration_timelines",
        "timeline_id registration_address",
    ),
    (
        "artifact_registrations",
        "owner_id registration_address artifact_class artifact_digest artifact_bytes registration_cbor",
    ),
    (
        "fork_publication_artifacts",
        "record_id operation_id fpa1_cbor",
    ),
    (
        "fork_publication_bindings",
        "child_id final_logical_head operation_id record_id fpb1_cbor",
    ),
    (
        "fork_publication_operations",
        "operation_id record_id fpo1_cbor",
    ),
    (
        "geographic_cell_admission_consent_records",
        "consent_record_id consent_revision consent_record_hash consent_record_cbor",
    ),
    (
        "geographic_cell_admission_dedup",
        "fingerprint timeline_id entity_id intent event_id event_seq snapshot_id snapshot_hash expires_at",
    ),
    (
        "geographic_cell_admission_fences",
        "timeline_id entity_id fence_cbor",
    ),
    (
        "geographic_cell_admission_links",
        "timeline_id event_id event_seq snapshot_id snapshot_hash snapshot_cbor",
    ),
    (
        "geographic_cell_admission_snapshots",
        "snapshot_id snapshot_hash timeline_id entity_id event_id event_seq snapshot_cbor",
    ),
    (
        "imported_fork_attribution_admissions",
        "import_operation_id child_id full_envelope_digest ifa1_cbor fae1_cbor",
    ),
    (
        "imported_fork_classifier_sources",
        "fcs1_digest fcs1_cbor",
    ),
    (
        "imported_fork_key_evidence",
        "import_operation_id ikr1_cbor ikt1_cbor",
    ),
    (
        "imported_fork_principal_owner_bindings",
        "pob1_operation_id principal_digest pob1_cbor",
    ),
    (
        "local_cut_owner_cuts",
        "owner_id cut_id operation_id intent_digest request_bytes commit_cbor receipt_cbor",
    ),
    (
        "local_cut_owner_state",
        "owner_id last_visible_cut_id last_visible_tick membership_epoch configuration_generation previous_visible_lcq1_hash inventory_generation",
    ),
    (
        "local_cut_owner_state_timelines",
        "owner_id timeline_id",
    ),
    (
        "local_cut_world_recordings",
        "owner_id cut_id timeline_id scope binding_hash binding_cbor receipt_cbor expected_head_cbor result_head_cbor",
    ),
    (
        "recipient_custody_directory_claims_v1",
        "directory_device directory_inode grantee_id",
    ),
    (
        "recipient_export_catalog_v1",
        "export_id owner_id recipient_epoch recipient_descriptor timeline_id local_head logical_head ciphertext_length ciphertext_digest",
    ),
    (
        "recipient_export_pending_v1",
        "export_id owner_id",
    ),
    (
        "recipient_export_withdrawals_v1",
        "export_id target owner_id timeline_id ciphertext_length ciphertext_digest directory_identity final_identity staging_identity capture_status objects_deleted disposition committed_elo1",
    ),
    (
        "recipient_key_destruction_receipts_v1",
        "owner_id epoch request_receipt deletion_receipt private_path file_device file_inode file_uid",
    ),
    (
        "recipient_key_inventory_v1",
        "owner_id epoch descriptor material_digest private_path file_device file_inode file_uid",
    ),
    (
        "subject_data_append_receipts",
        "operation_key subject_owner_id request_digest event_id",
    ),
    (
        "subject_key_deletion_receipts",
        "request_digest owner_id epoch artifact artifact_identity state receipt_digest",
    ),
    (
        "subject_key_staging",
        "owner_id epoch store_file_id root_timeline_id",
    ),
    (
        "world_dependency_branches",
        "scope node_hash node_cbor",
    ),
    (
        "world_key_evidence",
        "evidence_hash evidence_bytes",
    ),
];

/// A store with every table that any of its parts creates.
fn every_table(path: &str) -> Result<SqliteStore, Box<dyn std::error::Error>> {
    let store = SqliteStore::open(path)?;
    store.prepare_authority_schema()?;
    store.prepare_fork_admission_authority_schema()?;
    store.prepare_consent_revocation_journal_schema()?;
    store.prepare_counterfactual_schema()?;
    store.prepare_erasure_fence_rows_schema()?;
    store.prepare_gateway_consent_lease_schema()?;
    store.prepare_pipeline_admission_schema()?;
    store.prepare_subject_append_receipts_schema()?;
    store.prepare_subject_key_deletion_schema()?;
    store.prepare_subject_key_staging_schema()?;
    ensure_recipient_custody_tables(&store.conn)?;
    ensure_recipient_export_catalog(&store.conn)?;
    fallback_schema::ensure_for_provision(&store.conn)?;
    trust_schema::ensure_for_provision(&store.conn)?;
    Ok(store)
}

fn columns_of(store: &SqliteStore, table: &str) -> rusqlite::Result<Vec<String>> {
    let mut statement = store
        .conn
        .prepare("SELECT name FROM pragma_table_info(?1)")?;
    let columns = statement.query_map([table], |row| row.get(0))?.collect();
    columns
}

#[test]
fn every_table_and_column_is_classed() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("store.sqlite");
    let store = every_table(path.to_str().ok_or("path")?)?;
    let tables = {
        let mut statement = store.conn.prepare(
            "SELECT name FROM sqlite_master
                WHERE type = 'table' AND name NOT LIKE 'sqlite~_%' ESCAPE '~'
                ORDER BY name",
        )?;
        let names = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        names
    };
    let mut unlisted = Vec::new();
    for table in tables {
        let classed = [ENCRYPTED, CLEAR, HOST, UNUSED]
            .into_iter()
            .flatten()
            .find(|(name, _)| *name == table);
        for column in columns_of(&store, &table)? {
            if !classed.is_some_and(|(_, list)| list.split(' ').any(|one| one == column)) {
                unlisted.push(format!("{table}.{column}"));
            }
        }
    }
    assert_eq!(unlisted, Vec::<String>::new());
    Ok(())
}

#[test]
fn only_the_unused_list_is_refused() {
    for (name, _) in UNUSED {
        assert!(is_unused(name), "{name}");
    }
    for (name, _) in [ENCRYPTED, CLEAR, HOST].into_iter().flatten() {
        assert!(!is_unused(name), "{name}");
    }
}

#[test]
fn a_served_connection_refuses_the_unused_tables_and_still_purges() -> TestResult {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("store.sqlite");
    let mut store = every_table(path.to_str().ok_or("path")?)?;
    store.conn.execute(
        "INSERT INTO world_key_evidence VALUES (zeroblob(32), x'02')",
        [],
    )?;
    store.serve_person_keys(Some(Arc::new(TestPersonKeyServiceV1)))?;
    for sql in [
        "INSERT INTO world_key_evidence VALUES (randomblob(32), x'04')",
        "UPDATE world_key_evidence SET evidence_bytes = x'05'",
    ] {
        assert!(store.conn.execute(sql, []).is_err(), "{sql}");
    }
    store.conn.execute(
        "DELETE FROM world_key_evidence WHERE evidence_hash = x'09'",
        [],
    )?;
    store.conn.execute_batch("VACUUM")?;
    let held: i64 = store
        .conn
        .query_row("SELECT count(*) FROM world_key_evidence", [], |row| {
            row.get(0)
        })?;
    assert_eq!(held, 1);
    Ok(())
}

/// A store in memory with an open erasure gate.
fn gated_store() -> Result<SqliteStore, CoreError> {
    let mut store = SqliteStore::open(":memory:")?;
    store.bind_erasure_gate(Arc::new(ErasureContainmentGateV1::new_test_open()))?;
    Ok(store)
}

fn signed_events(store: &mut SqliteStore) -> Result<Vec<Event>, CoreError> {
    let source = store.create_timeline("source")?.id();
    let draft = EventDraft::new(
        EntityId::new(),
        Kind::new("test.kind"),
        CanonicalBytes::from_static(&[0xf6]),
    );
    store.append(source, &[draft])?;
    store.read(source, SeqRange::all()).map(|mut events| {
        for event in &mut events {
            event.signature = Some(Signature::from_bytes([7; 64]));
        }
        events
    })
}

#[test]
fn a_served_host_imports_no_signed_event_into_an_owned_timeline() -> TestResult {
    let mut store = gated_store()?;
    let events = signed_events(&mut store)?;
    store.serve_person_keys(Some(Arc::new(TestPersonKeyServiceV1)))?;
    let meta = TimelineMeta::root_owned("owned", EntityId::new());
    let id = meta.id;
    let refused = store.import_committed(meta, &events);
    assert!(matches!(refused, Err(CoreError::Storage(text)) if text == SIGNED_ON_OWNED));
    assert!(store.get_timeline(id)?.is_none());
    Ok(())
}

#[test]
fn a_signed_event_is_refused_only_when_served_and_owned() -> TestResult {
    let mut store = gated_store()?;
    let owned = store
        .create_timeline_with_meta(TimelineMeta::root_owned("owned", EntityId::new()))?
        .id();
    let clear = store.create_timeline("clear")?.id();
    assert!(store.refuse_signed_on_owned(owned, true).is_ok());
    store.serve_person_keys(None)?;
    for (timeline, signed, refused) in [
        (owned, false, false),
        (clear, true, false),
        (owned, true, true),
    ] {
        assert_eq!(
            store.refuse_signed_on_owned(timeline, signed).is_err(),
            refused
        );
    }
    Ok(())
}
