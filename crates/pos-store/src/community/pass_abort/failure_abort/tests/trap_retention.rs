//! The retained trap inputs a failure Abort publishes: the TRN1, its envelope
//! and key, the reserve it spends, and every case that retains nothing.

use pos_core::community_lifecycle::{
    community_catalogue_owner_v1, trap_coordinate_commitment_v1, CommunityArtifactHeaderInputV1,
    CommunityArtifactHeaderV1, CommunityArtifactKindV1, CommunityArtifactOperationV1,
    CommunityArtifactPurposeV1, CommunityEncryptedEnvelopeV1, CommunityLifecycleErrorV1 as Error,
    CommunityPreparedInvocationV1, RetainedTrapInputV1, RetainedTrapPlaintextV1,
};
use pos_core::{
    deletion_receipt, ArtifactDataClassV1, EventStore, Hash, KeyDestructionRequestV1,
    KeyRegistrationV1, KeyRegistryStateV1, TimelineId,
};
use ulid::Ulid;

use super::*;
use crate::community::trap_retention::{
    StagedTrapInputsV1, TrapPassV1, TrappedMemberV1, COMMUNITY_TRAP_INPUT_DEFAULT_BOUND_BYTES_V1,
    COMMUNITY_TRAP_INPUT_MAXIMUM_BOUND_BYTES_V1,
};
use crate::community::CommunityTrapInputNotRetainedCauseV1 as Cause;

/// The failure Abort of a trap of each due member.
fn abort_two_traps(scene: &mut Scene) -> TestResult {
    let failures = [trap(MEMBER_ZERO, 0x71), trap(MEMBER_ONE, 0x72)];
    scene.abort(input(Reason::ValidatedInvocationFailure, &failures))??;
    Ok(())
}

fn inputs(scene: &Scene) -> Vec<RetainedTrapInputV1> {
    scene.case.domain().retained_trap_inputs(target())
}

fn causes(scene: &Scene) -> Vec<Cause> {
    scene
        .case
        .domain()
        .trap_inputs_not_retained(target(), OPERATION)
        .iter()
        .map(|refused| refused.cause)
        .collect()
}

/// The live inputs and the reserve of T's context.
fn reserve_of(scene: &Scene) -> Fallible<(u64, u64)> {
    let context = scene
        .case
        .domain()
        .erasure_contexts
        .get(&target())
        .ok_or("no context")?;
    Ok((context.live_trap_inputs, context.reserve()))
}

/// The plaintext length of one retained input of this scene's invocations.
fn retained_length() -> Fallible<u64> {
    let mut scene = Scene::new(true)?;
    scene.trap_abort(MEMBER_ZERO, 0x71)??;
    let retained = inputs(&scene);
    let [record] = retained.as_slice() else {
        return Err("one input".into());
    };
    Ok(record.as_input().plaintext_length)
}

/// The COH1 `record`'s fields rebuild.
fn rebuilt_header(record: &RetainedTrapInputV1) -> Fallible<CommunityArtifactHeaderV1> {
    let fields = record.as_input();
    Ok(CommunityArtifactHeaderV1::new(
        CommunityArtifactHeaderInputV1 {
            timeline: fields.timeline,
            generation: fields.generation,
            purpose: CommunityArtifactPurposeV1::ExecutionState,
            operation: CommunityArtifactOperationV1::Control(fields.retention_id),
            record_kind: CommunityArtifactKindV1::RetainedTrapInput,
            scope_cover_digest: fields.scope_cover_digest,
            evidence_not_after_micros: fields.evidence_not_after_micros,
        },
    )?)
}

/// The TRN1 names the CFI1, the member, the scope cover and the horizon.
fn assert_index_record(scene: &Scene, record: &RetainedTrapInputV1) -> TestResult {
    let members = scene
        .case
        .domain()
        .pass_record(target(), OPERATION)
        .ok_or("no pass")?
        .reserved
        .members
        .clone();
    let failures = [trap(MEMBER_ZERO, 0x71)];
    let derived = derive_failure(pass_key()?, &members, &failures, scene.horizon)?;
    let fields = record.as_input();
    assert_eq!(
        fields.invocation_failure_digest,
        derived.invocations[0].digest
    );
    assert_eq!(fields.member_binding_digest, MEMBER_ZERO);
    assert_eq!(fields.timeline, target());
    assert_eq!(fields.generation, GENERATION);
    assert_eq!(fields.evidence_not_after_micros, scene.horizon);
    assert_eq!(
        fields.scope_cover_digest,
        CommunityScopeBindingV1::from_canonical_cbor(&scene.bytes.csb1)?.digest()
    );
    Ok(())
}

/// The ARD1 row holds the envelope under the header the TRN1 rebuilds, and
/// puts its one registered key in the erasure closure.
fn assert_registration(scene: &Scene, record: &RetainedTrapInputV1) -> TestResult {
    let domain = scene.case.domain();
    let row = domain
        .store
        .community_artifact_for_test(target(), record.as_input().envelope_artifact_digest)
        .ok_or("no ARD1 row")?;
    assert_eq!(
        row.owner_id(),
        &community_catalogue_owner_v1(target(), GENERATION)?
    );
    let envelope = CommunityEncryptedEnvelopeV1::from_canonical_cbor(row.artifact_bytes())?;
    assert_eq!(
        envelope.header().associated_data_digest(),
        rebuilt_header(record)?.associated_data_digest()
    );
    let identity = envelope.header().key_identity();
    let registration = row.registration().fields();
    assert_eq!(
        registration.data_class,
        ArtifactDataClassV1::PrivateSubjectData
    );
    let [dependency] = registration.key_dependencies.as_slice() else {
        return Err("one key dependency".into());
    };
    assert_eq!(dependency.identity, identity);
    let registry = EventStore::load_key_registry(&domain.store)?.ok_or("no registry")?;
    let registered = registry.key_record(identity).ok_or("unregistered key")?;
    assert_eq!(
        registered.private_material_digest,
        Some(dependency.material_digest)
    );
    Ok(())
}

/// The envelope opens under its own key to the invocation, the salt and the
/// coordinate the commitment covers.
fn assert_plaintext(scene: &Scene, record: &RetainedTrapInputV1) -> TestResult {
    let fields = record.as_input();
    let domain = scene.case.domain();
    let row = domain
        .store
        .community_artifact_for_test(target(), fields.envelope_artifact_digest)
        .ok_or("no ARD1 row")?;
    let key = domain.keys.get(&fields.retention_id).ok_or("no key")?;
    let plaintext = key.open_envelope(row.artifact_bytes())?;
    assert_eq!(fields.plaintext_length, plaintext.len() as u64);
    let opened = RetainedTrapPlaintextV1::from_canonical_cbor(&plaintext)?;
    let invocation = prepared(MEMBER_ZERO)?;
    assert_eq!(opened.cin1(), invocation.to_canonical_cbor().as_slice());
    let coordinate = opened.coordinate().as_input();
    assert_eq!(coordinate.prepared_invocation_digest, invocation.digest());
    assert_eq!(
        coordinate.execution_profile_digest,
        Hash::from_bytes([9; 32])
    );
    let rows = profile_rows(&scene.case.roster, scene.case.extra_plugin.as_ref())?;
    assert_eq!(
        coordinate.release_digest,
        rows[0].implementation().release_digest()
    );
    assert_eq!(coordinate.trap_class, ComponentTrapClassV1::Other);
    assert_eq!(
        fields.coordinate_commitment,
        trap_coordinate_commitment_v1(opened.coordinate(), opened.salt())
    );
    Ok(())
}

/// A trap retains the member's exact invocation under its own key, which is
/// closed once the envelope is sealed.
#[test]
fn a_trap_retains_its_members_invocation_under_its_own_key() -> TestResult {
    let mut scene = Scene::new(true)?;
    scene.trap_abort(MEMBER_ZERO, 0x71)??;
    let retained = inputs(&scene);
    let [record] = retained.as_slice() else {
        return Err("one input".into());
    };
    assert_index_record(&scene, record)?;
    assert_registration(&scene, record)?;
    assert_plaintext(&scene, record)?;
    assert!(causes(&scene).is_empty());
    let header = rebuilt_header(record)?;
    let key = scene
        .case
        .domain_mut()
        .keys
        .get_mut(&record.as_input().retention_id)
        .ok_or("no key")?;
    assert!(key.seal_envelope(header, b"again").is_err());
    Ok(())
}

/// Each trapped member holds one input under its own key, and each input
/// spends two targets of the context's reserve.
#[test]
fn each_trapped_member_spends_its_reserve() -> TestResult {
    let mut scene = Scene::new(true)?;
    assert_eq!(reserve_of(&scene)?, (0, 20));
    abort_two_traps(&mut scene)?;
    assert_eq!(reserve_of(&scene)?, (2, 16));
    let retained = inputs(&scene);
    let [zero, one] = retained.as_slice() else {
        return Err("two inputs".into());
    };
    assert_ne!(zero.as_input().retention_id, one.as_input().retention_id);
    assert_ne!(
        zero.as_input().envelope_artifact_digest,
        one.as_input().envelope_artifact_digest
    );
    let other = TimelineId::from_ulid(Ulid::from_bytes([0x78; 16]));
    assert!(scene.case.domain().retained_trap_inputs(other).is_empty());
    Ok(())
}

/// Only a component trap retains an input.
#[test]
fn a_failure_that_is_not_a_trap_retains_nothing() -> TestResult {
    let mut scene = Scene::new(true)?;
    let failures = [invalid_output(MEMBER_ZERO)];
    scene.abort(input(Reason::ValidatedInvocationFailure, &failures))??;
    assert!(inputs(&scene).is_empty());
    assert!(causes(&scene).is_empty());
    assert_eq!(reserve_of(&scene)?, (0, 20));
    assert!(EventStore::load_key_registry(&scene.case.domain().store)?.is_none());
    Ok(())
}

/// The byte bound counts the plaintext of every input the Timeline would
/// hold: exactly at the bound retains, one byte over records `ByteBound`
/// and the Abort still commits.
#[test]
fn the_byte_bound_counts_every_retained_plaintext() -> TestResult {
    let length = retained_length()?;
    for (bound, retained) in [
        (2 * length, 2),
        (2 * length - 1, 1),
        (length, 1),
        (length - 1, 0),
    ] {
        let mut scene = Scene::new(true)?;
        scene
            .case
            .domain_mut()
            .set_trap_input_byte_bound(target(), bound)?;
        abort_two_traps(&mut scene)?;
        assert_eq!(inputs(&scene).len(), retained, "{bound}");
        assert_eq!(causes(&scene), vec![Cause::ByteBound; 2 - retained]);
        assert_eq!(
            scene.pass_status(),
            Some(CommunityPassStatusV1::Aborted),
            "{bound}"
        );
    }
    Ok(())
}

/// A Timeline with no setting holds 64 MiB, and no setting passes 1 GiB.
#[test]
fn the_byte_bound_has_a_default_and_a_maximum() -> TestResult {
    assert_eq!(COMMUNITY_TRAP_INPUT_DEFAULT_BOUND_BYTES_V1, 67_108_864);
    assert_eq!(COMMUNITY_TRAP_INPUT_MAXIMUM_BOUND_BYTES_V1, 1_073_741_824);
    let mut scene = Scene::new(true)?;
    let domain = scene.case.domain_mut();
    domain.set_trap_input_byte_bound(target(), COMMUNITY_TRAP_INPUT_MAXIMUM_BOUND_BYTES_V1)?;
    assert_eq!(
        domain.set_trap_input_byte_bound(target(), COMMUNITY_TRAP_INPUT_MAXIMUM_BOUND_BYTES_V1 + 1),
        Err(Error::BoundsExceeded)
    );
    Ok(())
}

/// What the writer reads of the scene's pass, over `prepared`.
fn trap_pass<'a>(
    scene: &Scene,
    roster: &'a [pos_core::community_lifecycle::CommunityProfileMemberV1<'a>],
    prepared: &'a [&'a CommunityPreparedInvocationV1<'a>],
) -> Fallible<TrapPassV1<'a>> {
    Ok(TrapPassV1 {
        pass_key: pass_key()?,
        scope_cover_digest: Hash::from_bytes([0x11; 32]),
        evidence_not_after_micros: scene.horizon,
        cohort_key: COHORT_ID,
        roster,
        prepared,
    })
}

/// The trapped due member at `index` of the scene's pass.
fn trapped(scene: &Scene, index: usize) -> Fallible<TrappedMemberV1> {
    let member = scene
        .case
        .domain()
        .pass_record(target(), OPERATION)
        .ok_or("no pass")?
        .reserved
        .members[index];
    Ok(TrappedMemberV1 {
        invocation_failure_digest: Hash::from_bytes([0x22; 32]),
        member,
        trap_class: ComponentTrapClassV1::Unreachable,
    })
}

/// The key registry of the scene's store, empty before its first key.
fn registry(scene: &Scene) -> Fallible<KeyRegistryStateV1> {
    Ok(EventStore::load_key_registry(&scene.case.domain().store)?.unwrap_or_default())
}

/// Stage each member of `attempts` under its identity, over `registry`.
fn stage(
    scene: &Scene,
    registry: KeyRegistryStateV1,
    attempts: &[(usize, [u8; 16])],
) -> Fallible<StagedTrapInputsV1> {
    let rows = profile_rows(&scene.case.roster, scene.case.extra_plugin.as_ref())?;
    let invocations = [prepared(MEMBER_ZERO)?, prepared(MEMBER_ONE)?];
    let [zero, one] = &invocations;
    let held = [zero, one];
    let pass = trap_pass(scene, &rows, &held)?;
    let mut staged = StagedTrapInputsV1::over(registry);
    for (index, identity) in attempts {
        scene.case.domain().stage_trap_input(
            pass,
            trapped(scene, *index)?,
            *identity,
            &mut staged,
        )?;
    }
    Ok(staged)
}

fn causes_of(staged: &StagedTrapInputsV1) -> Vec<Cause> {
    staged
        .not_retained
        .iter()
        .map(|refused| refused.cause)
        .collect()
}

/// The causes of staging `attempts` over the scene's key registry.
fn staged_causes(scene: &Scene, attempts: &[(usize, [u8; 16])]) -> Fallible<Vec<Cause>> {
    stage(scene, registry(scene)?, attempts).map(|staged| causes_of(&staged))
}

/// A retention identity that already names a key, registered or held, is
/// refused.
#[test]
fn a_taken_retention_identity_retains_nothing() -> TestResult {
    let scene = Scene::new(true)?;
    let fresh = [0x5c; 16];
    assert_eq!(
        staged_causes(&scene, &[(0, fresh), (1, fresh)])?,
        [Cause::RetentionIdCollision]
    );
    assert_eq!(
        staged_causes(&scene, &[(0, COHORT_ID)])?,
        [Cause::RetentionIdCollision]
    );
    Ok(())
}

/// A member holds one live input: another is refused, while another member of
/// the Timeline still retains one, within the bytes the live input leaves.
#[test]
fn a_member_holds_one_live_input() -> TestResult {
    let mut scene = Scene::new(true)?;
    scene.trap_abort(MEMBER_ZERO, 0x71)??;
    let held = inputs(&scene)
        .first()
        .ok_or("one input")?
        .as_input()
        .retention_id;
    let fresh = [0x5d; 16];
    assert_eq!(
        staged_causes(&scene, &[(0, fresh)])?,
        [Cause::MemberRetentionHeld]
    );
    assert_eq!(staged_causes(&scene, &[(1, fresh)])?, []);
    assert_eq!(
        staged_causes(&scene, &[(1, held)])?,
        [Cause::RetentionIdCollision]
    );
    let length = inputs(&scene)
        .first()
        .ok_or("one input")?
        .as_input()
        .plaintext_length;
    scene
        .case
        .domain_mut()
        .set_trap_input_byte_bound(target(), 2 * length - 1)?;
    assert_eq!(staged_causes(&scene, &[(1, fresh)])?, [Cause::ByteBound]);
    Ok(())
}

/// A trapped member whose invocation the call does not hold refuses the Abort
/// with the pass unresolved.
#[test]
fn a_trap_without_its_invocation_refuses_the_abort() -> TestResult {
    let mut scene = Scene::new(true)?;
    scene
        .case
        .domain_mut()
        .pass_records
        .get_mut(&(target(), OPERATION))
        .ok_or("no pass")?
        .reserved
        .members[0]
        .cin1_digest = Hash::from_bytes([0x33; 32]);
    assert_eq!(
        scene.trap_abort(MEMBER_ZERO, 0x71)?.err(),
        Some(Error::InvalidBinding)
    );
    assert!(scene.unresolved());
    assert!(inputs(&scene).is_empty());
    Ok(())
}

/// The inputs alone refuse their retention identity, with the key neither
/// held nor registered.
#[test]
fn a_live_input_alone_refuses_its_retention_identity() -> TestResult {
    let mut scene = Scene::new(true)?;
    scene.trap_abort(MEMBER_ZERO, 0x71)??;
    let held = inputs(&scene)
        .first()
        .ok_or("one input")?
        .as_input()
        .retention_id;
    scene.case.domain_mut().keys.remove(&held).ok_or("no key")?;
    let staged = stage(&scene, KeyRegistryStateV1::default(), &[(1, held)])?;
    assert_eq!(causes_of(&staged), [Cause::RetentionIdCollision]);
    Ok(())
}

/// The identity of a destroyed key is never used again.
#[test]
fn a_destroyed_key_identity_is_never_reused() -> TestResult {
    let scene = Scene::new(true)?;
    let retention_id = [0x5e; 16];
    let identity = CommunityArtifactHeaderV1::new(CommunityArtifactHeaderInputV1 {
        timeline: target(),
        generation: GENERATION,
        purpose: CommunityArtifactPurposeV1::ExecutionState,
        operation: CommunityArtifactOperationV1::Control(retention_id),
        record_kind: CommunityArtifactKindV1::RetainedTrapInput,
        scope_cover_digest: Hash::from_bytes([0x11; 32]),
        evidence_not_after_micros: scene.horizon,
    })?
    .key_identity();
    let material = Hash::from_bytes([0x44; 32]);
    let mut registry = KeyRegistryStateV1::default();
    registry.register_key(KeyRegistrationV1::new(identity, material, None))?;
    let request = KeyDestructionRequestV1::new(identity, material, Hash::from_bytes([0x45; 32]));
    registry.begin_key_destruction(request)?;
    registry.complete_key_destruction(request, deletion_receipt(&request))?;
    let staged = stage(&scene, registry, &[(0, retention_id)])?;
    assert_eq!(causes_of(&staged), [Cause::RetentionIdCollision]);
    Ok(())
}

/// A taken retention identity commits the Abort, which records it.
#[test]
fn an_abort_records_a_taken_retention_identity() -> TestResult {
    let mut scene = Scene::new(true)?;
    let mut staged = prepare_abort(&mut scene, &[trap(MEMBER_ZERO, 0x71)])?;
    staged.trap_inputs = stage(&scene, registry(&scene)?, &[(0, COHORT_ID)])?;
    scene
        .case
        .domain_mut()
        .commit_failure_abort(&SEAL, *staged)?;
    assert_eq!(scene.pass_status(), Some(CommunityPassStatusV1::Aborted));
    assert_eq!(causes(&scene), [Cause::RetentionIdCollision]);
    assert!(inputs(&scene).is_empty());
    Ok(())
}

/// A member that already holds a live input commits the Abort, which records
/// that it retained nothing more.
#[test]
fn an_abort_records_a_member_that_already_holds_an_input() -> TestResult {
    let mut scene = Scene::new(true)?;
    let earlier = stage(&scene, registry(&scene)?, &[(0, [0x5d; 16])])?;
    let domain = scene.case.domain_mut();
    domain.register_trap_keys(&earlier)?;
    domain.publish_trap_inputs((target(), [0x99; 16]), earlier);
    scene.trap_abort(MEMBER_ZERO, 0x71)??;
    assert_eq!(causes(&scene), [Cause::MemberRetentionHeld]);
    assert_eq!(inputs(&scene).len(), 1);
    assert_eq!(reserve_of(&scene)?, (1, 18));
    Ok(())
}

/// An input the byte bound refuses registers no key, holds none and spends
/// no reserve.
#[test]
fn a_refused_input_leaves_the_registry_vault_and_reserve_untouched() -> TestResult {
    let mut scene = Scene::new(true)?;
    scene
        .case
        .domain_mut()
        .set_trap_input_byte_bound(target(), 0)?;
    let keys = scene.case.domain().keys.len();
    scene.trap_abort(MEMBER_ZERO, 0x71)??;
    assert_eq!(causes(&scene), [Cause::ByteBound]);
    assert!(EventStore::load_key_registry(&scene.case.domain().store)?.is_none());
    assert_eq!(scene.case.domain().keys.len(), keys);
    assert_eq!(reserve_of(&scene)?, (0, 20));
    Ok(())
}

/// A retry returns the original receipt and retains nothing more.
#[test]
fn a_retried_trap_abort_retains_once() -> TestResult {
    let mut scene = Scene::new(true)?;
    scene.trap_abort(MEMBER_ZERO, 0x71)??;
    let retained = inputs(&scene);
    scene.trap_abort(MEMBER_ZERO, 0x71)??;
    assert!(inputs(&scene) == retained);
    assert!(causes(&scene).is_empty());
    assert_eq!(reserve_of(&scene)?, (1, 18));
    Ok(())
}

/// The key registry is read only for a trapped member: one that fails
/// validation refuses a trap and lets any other failure Abort commit.
#[test]
fn an_abort_without_a_trap_reads_no_key_registry() -> TestResult {
    let mut scene = Scene::new(true)?;
    scene
        .case
        .domain_mut()
        .store
        .corrupt_key_registry_for_test();
    assert_eq!(
        scene.trap_abort(MEMBER_ZERO, 0x71)?.err(),
        Some(Error::StorageUnavailable)
    );
    assert!(scene.unresolved());
    let failures = [invalid_output(MEMBER_ZERO)];
    scene.abort(input(Reason::ValidatedInvocationFailure, &failures))??;
    assert_eq!(scene.pass_status(), Some(CommunityPassStatusV1::Aborted));
    Ok(())
}
