#![cfg(target_os = "linux")]
//! Public-interface tests for the signed checkpoint as the commit point of the publication
//! store: the history pin, writer and reader modes, admission before any write, tampering,
//! trust at publication and history key changes.

use crate::support::publication_fixture::{
    anchor_at, checkpoint_at, checkpoint_path, chs1, forge_checkpoint, hex, history_signer,
    manifest_key, manifest_value, pins, policy_bytes, registered, sweep, tree_snapshot,
    with_signer, Inputs, Sandbox, HISTORY_SEED, LATER_VALID_THROUGH, LIMITATIONS, STORE_ID,
    STORE_NONCE, TRUSTED_UTC_SECOND, VALID_THROUGH,
};
use crate::support::revocations::revoke;
use crate::support::TestResult;
use ed25519_dalek::SigningKey;
use pos_conformance::conformance_publication::{
    ConformanceHistoryAnchorV1, ConformancePublicationErrorV1 as Error,
    ConformancePublicationStorePortV1, ConformancePublisherV1, ConformanceStoreInitV1,
    ConformanceStoreInstanceV1, CreateOutcomeV1, FilesystemPublicationStoreV1,
    GovernancePublicationV1, PublishedObjectKindV1, PublishedObjectV1, RemovalRequestV1,
    StoreEntryV1,
};
use pos_conformance::{
    ConformanceArtifactKindV1, ConformanceArtifactRefusalV1, ConformanceGovernanceErrorV1,
    ConformanceHistoryCheckpointV1, ConformanceHistoryRecordKindV1 as Kind, ConformanceHistoryV1,
    ConformanceKeyRefusalV1, ConformanceRetentionV1, ConformanceRevocationKindV1,
    ConformanceTrustPolicyV1, HistorySignerV1, ReportAttestationErrorV1,
    HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1,
};
use pos_core::{KeyRegistryErrorV1, KeyRegistryStateV1, KeyRoleV1};
use pos_crypto::dsse::DsseEnvelopeV1;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::rc::Rc;

type Publisher = ConformancePublisherV1<FilesystemPublicationStoreV1>;

/// The seed of a second history key, admitted only by the policies that list it.
const NEW_SEED: u8 = 13;

/// A store holding the standard report under trust that outlasts its checkpoints.
fn published() -> TestResult<(Sandbox, Publisher, Inputs)> {
    let sandbox = Sandbox::new()?;
    let inputs = Inputs::new()?.with_longer_trust()?;
    let mut publisher = ConformancePublisherV1::new(sandbox.store_of(&inputs)?);
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    Ok((sandbox, publisher, inputs))
}

/// `inputs` with one more policy after its newest one, edited by `edit`.
fn with_epoch(
    inputs: &Inputs,
    edit: impl FnOnce(&mut ConformanceTrustPolicyV1),
) -> TestResult<Inputs> {
    let newest = inputs.chain.last().ok_or("an empty chain")?;
    let previous = ConformanceTrustPolicyV1::from_canonical_cbor(newest)?;
    let next = policy_bytes(|policy| {
        *policy = previous.clone();
        policy.epoch += 1;
        policy.previous_policy_digest = Some(*blake3::hash(newest).as_bytes());
        edit(policy);
    })?;
    let mut inputs = inputs.clone();
    inputs.chain.push(next);
    Ok(inputs)
}

fn public_key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32])
        .verifying_key()
        .to_bytes()
}

fn key_id(seed: u8) -> [u8; 32] {
    *blake3::hash(&public_key(seed)).as_bytes()
}

fn history_roots(seeds: &[u8]) -> Vec<[u8; 32]> {
    let mut roots: Vec<[u8; 32]> = seeds.iter().map(|seed| public_key(*seed)).collect();
    roots.sort_unstable();
    roots
}

/// Renew the checkpoint `anchor` pins with the key of `seed` and the trust of `inputs`.
fn renew<S: ConformancePublicationStorePortV1>(
    publisher: &mut ConformancePublisherV1<S>,
    inputs: &Inputs,
    anchor: ConformanceHistoryAnchorV1,
    seed: u8,
) -> TestResult<Result<ConformanceHistoryAnchorV1, Error>> {
    inputs.with_bundle(|trust| {
        with_signer(seed, |signer| {
            publisher.renew_history_checkpoint_v1(anchor, trust, &inputs.valid_through, signer)
        })
    })
}

fn verify(
    publisher: &Publisher,
    inputs: &Inputs,
    anchor: ConformanceHistoryAnchorV1,
) -> Option<Error> {
    publisher
        .verify_published_report_v1(&inputs.report.report_digest, inputs.pins, anchor)
        .err()
}

fn verify_with_trust(
    publisher: &Publisher,
    inputs: &Inputs,
    anchor: ConformanceHistoryAnchorV1,
) -> Option<Error> {
    inputs.with_bundle(|trust| {
        publisher
            .verify_published_report_with_trust_v1(&inputs.report.report_digest, trust, anchor)
            .err()
    })
}

/// The inputs as a caller at `second` would hold them.
fn at(inputs: &Inputs, second: i64) -> Inputs {
    let mut inputs = inputs.clone();
    inputs.pins.trusted_utc_second = second;
    inputs
}

const fn not_admitted(refusal: ConformanceKeyRefusalV1) -> Error {
    Error::HistoryCheckpointSignerNotAdmitted(refusal)
}

/// Write `checkpoint` signed by the key of `seed` as the checkpoint of its sequence.
fn plant(root: &Path, mut checkpoint: ConformanceHistoryCheckpointV1, seed: u8) -> TestResult {
    checkpoint.record_digest = checkpoint.computed_record_digest();
    let envelope = DsseEnvelopeV1::sign(
        HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1,
        checkpoint.to_canonical_cbor()?,
        &SigningKey::from_bytes(&[seed; 32]),
    )
    .to_canonical_json();
    let path = checkpoint_path(root, checkpoint.sequence);
    fs::create_dir_all(path.parent().ok_or("no parent")?)?;
    fs::write(path, envelope)?;
    Ok(())
}

/// The record that would follow the checkpoint of `sequence`.
fn successor(root: &Path, sequence: u64) -> TestResult<ConformanceHistoryCheckpointV1> {
    let mut checkpoint = checkpoint_at(root, sequence)?;
    checkpoint.previous_checkpoint_digest = Some(anchor_at(root, sequence)?.checkpoint_digest);
    checkpoint.sequence += 1;
    Ok(checkpoint)
}

fn retention(digest: [u8; 32]) -> TestResult<ConformanceRetentionV1> {
    Ok(ConformanceRetentionV1::new(
        digest,
        ConformanceArtifactKindV1::Report,
        "2025-01-01",
        0,
    )?)
}

/// Publish the retention record of the report and remove the report, returning the newest
/// anchor.
fn remove_report(
    sandbox: &Sandbox,
    publisher: &mut Publisher,
    inputs: &Inputs,
) -> TestResult<ConformanceHistoryAnchorV1> {
    let record = retention(inputs.report.report_digest)?;
    let history = ConformanceHistoryV1::new(inputs.report.profile_digest)
        .append(Kind::Retention, record.record_digest);
    let history = chs1(&history)?;
    let bytes = record.to_canonical_cbor()?;
    let anchor = sandbox.anchor()?;
    let governed = inputs.with_bundle(|trust| {
        let input = GovernancePublicationV1 {
            history: &[&history],
            records: &[&bytes],
            segments: &[],
            trust: *trust,
            valid_through: &inputs.valid_through,
        };
        with_signer(HISTORY_SEED, |signer| {
            publisher.publish_governance_v1(&input, anchor, signer)
        })
    })??;
    let removed = inputs.with_bundle(|trust| {
        let request = RemovalRequestV1 {
            retention_record_digest: record.record_digest,
            profile_digest: inputs.report.profile_digest,
            today: "2027-01-01",
            current_stable_major: 2,
            trust: *trust,
            anchor: governed.checkpoint,
            valid_through: &inputs.valid_through,
        };
        with_signer(HISTORY_SEED, |signer| {
            publisher.remove_retired_v1(&request, signer)
        })
    })??;
    Ok(removed.1)
}

#[test]
fn every_change_advances_the_checkpoint_by_one_and_old_pins_still_resolve() -> TestResult {
    let sandbox = Sandbox::new()?;
    let inputs = Inputs::new()?.with_longer_trust()?;
    let mut publisher = ConformancePublisherV1::new(sandbox.store_of(&inputs)?);
    let genesis = sandbox.anchor()?;
    assert_eq!(genesis.sequence, 1);
    let root = sandbox.path("store");
    assert_eq!(checkpoint_at(&root, 1)?.manifest_root, None);
    assert_eq!(checkpoint_at(&root, 1)?.store_id, STORE_ID);

    let first = inputs.publish(&mut publisher, genesis)?;
    assert_eq!(first.checkpoint, sandbox.anchor()?);
    assert_eq!(first.checkpoint.sequence, 2);
    let renewed = renew(&mut publisher, &inputs, first.checkpoint, HISTORY_SEED)??;
    assert_eq!(renewed, sandbox.anchor()?);
    assert_eq!(renewed.sequence, 3);
    assert_eq!(
        checkpoint_at(&root, 3)?.manifest_root,
        checkpoint_at(&root, 2)?.manifest_root
    );
    for anchor in [genesis, first.checkpoint, renewed] {
        assert_eq!(verify(&publisher, &inputs, anchor), None);
        assert_eq!(verify_with_trust(&publisher, &inputs, anchor), None);
    }
    let newer = with_epoch(&inputs, |_| {})?;
    assert_eq!(verify_with_trust(&publisher, &newer, renewed), None);
    let older = Inputs::new()?;
    assert_eq!(
        verify_with_trust(&publisher, &older, renewed),
        Some(Error::HistoryRolledBack)
    );
    Ok(())
}

#[test]
fn an_expired_store_can_only_be_renewed() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let mut later = at(&inputs, TRUSTED_UTC_SECOND + 1);
    LATER_VALID_THROUGH.clone_into(&mut later.valid_through);
    let anchor = sandbox.anchor()?;
    assert_eq!(
        verify(&publisher, &later, anchor),
        Some(Error::HistoryCheckpointStale)
    );
    let renewed = renew(&mut publisher, &later, anchor, HISTORY_SEED)??;
    assert_eq!(verify(&publisher, &later, renewed), None);
    Ok(())
}

#[test]
fn a_writer_builds_only_on_the_pin_while_a_reader_accepts_newer() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let pinned = sandbox.anchor()?;
    renew(&mut publisher, &inputs, pinned, HISTORY_SEED)??;
    assert_eq!(verify(&publisher, &inputs, pinned), None);
    let before = tree_snapshot(&sandbox.path("store"))?;
    let unpinned = Some(Error::HistoryCheckpointUnpinned);
    assert_eq!(inputs.publish(&mut publisher, pinned).err(), unpinned);
    assert_eq!(
        renew(&mut publisher, &inputs, pinned, HISTORY_SEED)?.err(),
        unpinned
    );
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    Ok(())
}

/// The refusal of each signing call over an unchanged store, for the signer `signer`.
fn refusals(
    sandbox: &Sandbox,
    publisher: &mut Publisher,
    inputs: &Inputs,
    mut signer: HistorySignerV1<'_, KeyRegistryStateV1>,
) -> TestResult<Vec<Option<Error>>> {
    let anchor = sandbox.anchor()?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    let record = retention(inputs.report.report_digest)?;
    let history = ConformanceHistoryV1::new(inputs.report.profile_digest)
        .append(Kind::Retention, record.record_digest);
    let history = chs1(&history)?;
    let bytes = record.to_canonical_cbor()?;
    let mut refused = inputs.with_bundle(|trust| {
        let governance = GovernancePublicationV1 {
            history: &[&history],
            records: &[&bytes],
            segments: &[],
            trust: *trust,
            valid_through: &inputs.valid_through,
        };
        let removal = RemovalRequestV1 {
            retention_record_digest: record.record_digest,
            profile_digest: inputs.report.profile_digest,
            today: "2027-01-01",
            current_stable_major: 2,
            trust: *trust,
            anchor,
            valid_through: &inputs.valid_through,
        };
        vec![
            publisher
                .publish_governance_v1(&governance, anchor, &mut signer)
                .err(),
            publisher.remove_retired_v1(&removal, &mut signer).err(),
            publisher
                .renew_history_checkpoint_v1(anchor, trust, &inputs.valid_through, &mut signer)
                .err(),
        ]
    });
    let root = sandbox.path("refused");
    refused.push(inputs.with_bundle(|trust| {
        let input = ConformanceStoreInitV1 {
            instance: ConformanceStoreInstanceV1::Project,
            store_id: STORE_ID,
            store_nonce: STORE_NONCE,
            trust: *trust,
            valid_through: &inputs.valid_through,
        };
        FilesystemPublicationStoreV1::init_v1(&root, &input, &mut signer).err()
    }));
    assert!(!root.exists());
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    Ok(refused)
}

/// Require every signing call to refuse the key of `seed` under `role` with `error`.
///
/// A removal of a record that is not published is refused after its signer is admitted, so it
/// reports the refusal of the signer only when the signer itself is refused.
fn assert_refused(
    sandbox: &Sandbox,
    publisher: &mut Publisher,
    inputs: &Inputs,
    role: KeyRoleV1,
    seed: u8,
    error: &Error,
) -> TestResult {
    let (mut registry, material, identity) = registered(role, seed)?;
    let signer = HistorySignerV1 {
        registry: &mut registry,
        key: &material,
        identity,
    };
    for refused in refusals(sandbox, publisher, inputs, signer)? {
        assert_eq!(refused.as_ref(), Some(error));
    }
    Ok(())
}

#[test]
fn every_signing_call_admits_its_signer_before_writing_anything() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let history = KeyRoleV1::ConformanceHistorySigning;
    let refused = |refusal| Error::HistoryCheckpointSignerNotAdmitted(refusal);
    assert_refused(
        &sandbox,
        &mut publisher,
        &inputs,
        history,
        NEW_SEED,
        &refused(ConformanceKeyRefusalV1::UnknownRoot),
    )?;
    assert_refused(
        &sandbox,
        &mut publisher,
        &inputs,
        history,
        7,
        &refused(ConformanceKeyRefusalV1::RoleMismatch),
    )?;
    assert_refused(
        &sandbox,
        &mut publisher,
        &inputs,
        KeyRoleV1::ConformanceReportSigning,
        HISTORY_SEED,
        &Error::HistoryCheckpointSigning(KeyRegistryErrorV1::SigningPurposeMismatch),
    )?;
    let revoked = with_epoch(&inputs, |policy| {
        policy.revocation_set_root =
            revoke(&[(ConformanceRevocationKindV1::KeyId, key_id(HISTORY_SEED))]);
    })?;
    assert_refused(
        &sandbox,
        &mut publisher,
        &revoked,
        history,
        HISTORY_SEED,
        &refused(ConformanceKeyRefusalV1::Revoked),
    )?;
    Ok(())
}

#[test]
fn a_window_beyond_the_trust_or_an_unregistered_key_writes_nothing() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let anchor = sandbox.anchor()?;
    let before = tree_snapshot(&sandbox.path("store"))?;
    let mut beyond = inputs.clone();
    "2027-03-01T00:00:01Z".clone_into(&mut beyond.valid_through);
    let validity = Some(Error::HistoryCheckpointValidity);
    let mut other =
        Inputs::build(LIMITATIONS, 7, |report| report.report_id = [2; 16])?.with_longer_trust()?;
    other.valid_through.clone_from(&beyond.valid_through);
    assert_eq!(other.publish(&mut publisher, anchor).err(), validity);
    assert_eq!(
        renew(&mut publisher, &beyond, anchor, HISTORY_SEED)?.err(),
        validity
    );
    let init = |inputs: &Inputs, store_id: &str, registry: &mut KeyRegistryStateV1| {
        let (_, material, identity) =
            registered(KeyRoleV1::ConformanceHistorySigning, HISTORY_SEED)?;
        let mut signer = HistorySignerV1 {
            registry,
            key: &material,
            identity,
        };
        let root = sandbox.path("refused");
        let refused = inputs.with_bundle(|trust| {
            let input = ConformanceStoreInitV1 {
                instance: ConformanceStoreInstanceV1::Project,
                store_id,
                store_nonce: STORE_NONCE,
                trust: *trust,
                valid_through: &inputs.valid_through,
            };
            FilesystemPublicationStoreV1::init_v1(&root, &input, &mut signer).err()
        });
        assert!(!root.exists());
        TestResult::Ok(refused)
    };
    let (mut registry, ..) = registered(KeyRoleV1::ConformanceHistorySigning, HISTORY_SEED)?;
    assert_eq!(init(&beyond, STORE_ID, &mut registry)?, validity);
    assert_eq!(
        init(&inputs, "", &mut registry)?,
        Some(Error::Governance(
            ConformanceGovernanceErrorV1::FieldOutOfBounds
        ))
    );
    assert!(matches!(
        init(&inputs, STORE_ID, &mut KeyRegistryStateV1::new())?,
        Some(Error::HistoryCheckpointSigning(_))
    ));
    assert_eq!(tree_snapshot(&sandbox.path("store"))?, before);
    Ok(())
}

#[test]
fn an_owner_local_store_cannot_take_a_project_store_id() -> TestResult {
    let sandbox = Sandbox::new()?;
    let inputs = Inputs::new()?;
    let init = |name: &str, instance, store_id: &str| -> TestResult<Option<Error>> {
        let root = sandbox.path(name);
        let refused = inputs.with_bundle(|trust| {
            let input = ConformanceStoreInitV1 {
                instance,
                store_id,
                store_nonce: STORE_NONCE,
                trust: *trust,
                valid_through: VALID_THROUGH,
            };
            with_signer(HISTORY_SEED, |signer| {
                FilesystemPublicationStoreV1::init_v1(&root, &input, signer).err()
            })
        })?;
        assert_eq!(root.exists(), refused.is_none(), "{store_id}");
        Ok(refused)
    };
    let owner = ConformanceStoreInstanceV1::OwnerLocal;
    let project = ConformanceStoreInstanceV1::Project;
    let reserved = Some(Error::StoreIdReserved);
    for store_id in ["pigloros-conformance", "pigloros-conformance-r2"] {
        assert_eq!(init("reserved", owner, store_id)?, reserved, "{store_id}");
    }
    assert_eq!(init("similar", owner, "pigloros-conformances")?, None);
    assert_eq!(init("owner", owner, "owner-traps")?, None);
    assert_eq!(init("project", project, "pigloros-conformance")?, None);
    assert_eq!(init("rerooted", project, "pigloros-conformance-r2")?, None);
    for store_id in ["a-p-b", "a-b-c", "a/b", "a..b", "a.lock"] {
        for instance in [project, owner] {
            assert_eq!(
                init("separated", instance, store_id)?,
                Some(Error::Governance(
                    ConformanceGovernanceErrorV1::FieldOutOfBounds
                )),
                "{store_id}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_store_is_not_created_from_a_chain_that_lacks_its_first_policy() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut inputs = with_epoch(&Inputs::new()?, |_| {})?;
    let first = inputs.chain.remove(0);
    inputs.pins = pins(&inputs.chain[0], TRUSTED_UTC_SECOND)?;
    let root = sandbox.path("refused");
    let refused = inputs.with_bundle(|trust| {
        let input = ConformanceStoreInitV1 {
            instance: ConformanceStoreInstanceV1::Project,
            store_id: STORE_ID,
            store_nonce: STORE_NONCE,
            trust: *trust,
            valid_through: VALID_THROUGH,
        };
        with_signer(HISTORY_SEED, |signer| {
            FilesystemPublicationStoreV1::init_v1(&root, &input, signer).err()
        })
    })?;
    assert_eq!(
        refused,
        Some(Error::ObjectMissing(StoreEntryV1::Object(
            PublishedObjectV1 {
                kind: PublishedObjectKindV1::TrustPolicy,
                name: *blake3::hash(&first).as_bytes(),
            }
        )))
    );
    assert!(!root.exists());
    Ok(())
}

#[test]
fn a_store_is_not_created_from_a_chain_whose_first_policy_is_not_epoch_1() -> TestResult {
    let sandbox = Sandbox::new()?;
    let mut inputs = Inputs::new()?;
    inputs.chain = vec![policy_bytes(|policy| policy.epoch = 2)?];
    inputs.pins = pins(&inputs.chain[0], TRUSTED_UTC_SECOND)?;
    let root = sandbox.path("refused");
    let refused = inputs.with_bundle(|trust| {
        let input = ConformanceStoreInitV1 {
            instance: ConformanceStoreInstanceV1::Project,
            store_id: STORE_ID,
            store_nonce: STORE_NONCE,
            trust: *trust,
            valid_through: VALID_THROUGH,
        };
        with_signer(HISTORY_SEED, |signer| {
            FilesystemPublicationStoreV1::init_v1(&root, &input, signer).err()
        })
    })?;
    assert_eq!(refused, Some(Error::TrustChainNotFromFirstEpoch));
    assert!(!root.exists());
    Ok(())
}

#[test]
fn a_store_behind_its_pin_is_rolled_back_and_an_older_pin_does_not_see_a_withdrawal() -> TestResult
{
    let (sandbox, mut publisher, inputs) = published()?;
    let older = sandbox.anchor()?;
    let newer = remove_report(&sandbox, &mut publisher, &inputs)?;
    let removed = Some(Error::ReportRemoved(inputs.report.report_digest));
    assert_eq!(verify(&publisher, &inputs, newer), removed);
    // The older pin walks up to the removal and its tombstone.
    assert_eq!(verify(&publisher, &inputs, older), removed);
    for sequence in older.sequence + 1..=newer.sequence {
        fs::remove_dir_all(sandbox.path("store/checkpoints").join(sequence.to_string()))?;
    }
    let rolled_back = Some(Error::HistoryRolledBack);
    assert_eq!(verify(&publisher, &inputs, newer), rolled_back);
    assert_eq!(
        renew(&mut publisher, &inputs, newer, HISTORY_SEED)?.err(),
        rolled_back
    );
    let mut wrong = older;
    wrong.checkpoint_digest = [1; 32];
    assert_eq!(verify(&publisher, &inputs, wrong), rolled_back);
    // The older pin cannot know of the removal; the files it needs are gone.
    assert_eq!(
        verify(&publisher, &inputs, older),
        Some(Error::CheckpointEntryMismatch(StoreEntryV1::ReportIndex(
            inputs.report.report_digest
        )))
    );
    fs::remove_dir_all(sandbox.path("store/checkpoints"))?;
    assert_eq!(verify(&publisher, &inputs, older), rolled_back);
    Ok(())
}

#[test]
fn only_checkpoint_and_staging_names_are_allowed_among_the_checkpoints() -> TestResult {
    let sandbox = Sandbox::new()?;
    let store = sandbox.store()?;
    let directory = sandbox.path("store/checkpoints");
    let staging = format!(".pigloros-conformance-staging-{}", hex(&[7; 32]));
    fs::create_dir(directory.join(&staging))?;
    fs::create_dir(directory.join("12"))?;
    fs::create_dir(directory.join("3"))?;
    assert_eq!(store.checkpoint_sequences()?, [1, 3, 12]);
    let invalid = Some(Error::HistoryCheckpointInvalid);
    let near_misses = [
        format!(".pigloros-conformance-staging-{}", &hex(&[7; 32])[1..]),
        format!(
            ".pigloros-conformance-staging-{}",
            hex(&[0xab; 32]).to_uppercase()
        ),
        ".pigloros-conformance-staging-".to_owned(),
        format!(".pigloros-conformance-stage-{}", hex(&[7; 32])),
    ];
    let names = ["007", "0", "1a", "+1", "18446744073709551616", "CATEGORY2"];
    for name in names.map(str::to_owned).into_iter().chain(near_misses) {
        let path = directory.join(&name);
        fs::create_dir(&path)?;
        assert_eq!(store.checkpoint_sequences().err(), invalid, "{name}");
        fs::remove_dir(&path)?;
    }
    for name in ["2", "stray", staging.as_str()] {
        let path = directory.join(name);
        if path.exists() {
            fs::remove_dir(&path)?;
        }
        fs::write(&path, b"x")?;
        assert_eq!(store.checkpoint_sequences().err(), invalid, "file {name}");
        fs::remove_file(&path)?;
        symlink(directory.join("1"), &path)?;
        assert_eq!(store.checkpoint_sequences().err(), invalid, "link {name}");
        fs::remove_file(&path)?;
    }
    fs::remove_file(directory.join("CATEGORY"))?;
    fs::create_dir(directory.join("CATEGORY"))?;
    assert_eq!(store.checkpoint_sequences().err(), invalid);
    Ok(())
}

#[test]
fn a_planted_or_foreign_checkpoint_is_refused() -> TestResult {
    let (sandbox, publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let root = sandbox.path("store");
    let invalid = Some(Error::HistoryCheckpointInvalid);
    let top = checkpoint_path(&root, pin.sequence + 1);
    fs::create_dir(top.parent().ok_or("no parent")?)?;

    for bytes in [b"junk".to_vec(), vec![0; 1 << 17]] {
        fs::write(&top, bytes)?;
        assert_eq!(verify(&publisher, &inputs, pin), invalid);
    }
    plant(&root, successor(&root, pin.sequence)?, NEW_SEED)?;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(not_admitted(ConformanceKeyRefusalV1::UnknownRoot))
    );
    let planted = DsseEnvelopeV1::from_canonical_json(&fs::read(&top)?, 1 << 16)?;
    let signed_by_history = DsseEnvelopeV1::sign(
        HISTORY_CHECKPOINT_PAYLOAD_TYPE_V1,
        planted.payload().to_vec(),
        &history_signer(),
    )
    .to_canonical_json();
    let mut text = String::from_utf8(signed_by_history)?;
    let at = text.find("\"sig\":\"").ok_or("no signature")? + 7;
    let replacement = if text[at..].starts_with('A') {
        "B"
    } else {
        "A"
    };
    text.replace_range(at..=at, replacement);
    fs::write(&top, text)?;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(Error::HistoryCheckpointSignature)
    );

    let edits: [fn(&mut ConformanceHistoryCheckpointV1); 3] = [
        |checkpoint| "other-store".clone_into(&mut checkpoint.store_id),
        |checkpoint| checkpoint.store_nonce = [4; 32],
        |checkpoint| checkpoint.sequence += 1,
    ];
    for edit in edits {
        let mut checkpoint = successor(&root, pin.sequence)?;
        edit(&mut checkpoint);
        let sequence = checkpoint.sequence;
        plant(&root, checkpoint, HISTORY_SEED)?;
        if sequence != pin.sequence + 1 {
            // Under the next name, a checkpoint of a later sequence.
            fs::rename(checkpoint_path(&root, sequence), &top)?;
            fs::remove_dir(
                checkpoint_path(&root, sequence)
                    .parent()
                    .ok_or("no parent")?,
            )?;
        }
        assert_eq!(verify(&publisher, &inputs, pin), invalid);
    }
    Ok(())
}

#[test]
fn a_broken_link_below_the_newest_checkpoint_is_refused() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let root = sandbox.path("store");
    let second = renew(&mut publisher, &inputs, pin, HISTORY_SEED)??;
    renew(&mut publisher, &inputs, second, HISTORY_SEED)??;
    let middle = fs::read(checkpoint_path(&root, second.sequence))?;

    // Another checkpoint of the same sequence, which the newest one does not link to.
    let mut other = checkpoint_at(&root, second.sequence)?;
    LATER_VALID_THROUGH.clone_into(&mut other.offline_valid_through);
    plant(&root, other, HISTORY_SEED)?;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(Error::HistoryRolledBack)
    );
    fs::write(checkpoint_path(&root, second.sequence), middle)?;
    assert_eq!(verify(&publisher, &inputs, pin), None);

    // Links that hold, but to a checkpoint issued after the one above it.
    let mut late = successor(&root, second.sequence + 1)?;
    "2027-01-15T07:00:00Z".clone_into(&mut late.issued_at);
    plant(&root, late, HISTORY_SEED)?;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(Error::HistoryCheckpointInvalid)
    );
    Ok(())
}

#[test]
fn a_newer_manifest_that_drops_or_rewrites_anything_is_refused() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let root = sandbox.path("store");
    let report = inputs.report.report_digest;
    let profile = inputs.report.profile_digest;
    let pin = remove_report(&sandbox, &mut publisher, &inputs)?;

    let other = ConformanceHistoryV1::new(profile).append(Kind::Retention, [2; 32]);
    let segment = other.segments()?.pop().ok_or("no segment")?;
    let mut store = FilesystemPublicationStoreV1::open_v1(&root)?;
    store.create(
        &StoreEntryV1::History {
            profile_digest: profile,
            record_digest: segment.record_digest,
        },
        &segment.to_canonical_cbor()?,
    )?;
    let tombstone = manifest_key(2, 7, &report);
    assert!(manifest_value(&root, pin.sequence, &tombstone)?.is_some());
    let profile_key = manifest_key(0, 0, &profile);
    let append_only = Error::Governance(ConformanceGovernanceErrorV1::HistoryNotAppendOnly);
    let shrunk = Error::CheckpointSetShrunk;
    let cases: [(BTreeMap<_, _>, BTreeSet<_>, &Error); 4] = [
        (
            BTreeMap::from([(profile_key.clone(), segment.record_digest)]),
            BTreeSet::new(),
            &append_only,
        ),
        (BTreeMap::new(), BTreeSet::from([profile_key]), &append_only),
        (
            BTreeMap::from([(tombstone.clone(), [5; 32])]),
            BTreeSet::new(),
            &shrunk,
        ),
        (BTreeMap::new(), BTreeSet::from([tombstone]), &shrunk),
    ];
    for (number, (inserts, deletes, error)) in cases.into_iter().enumerate() {
        let next = pin.sequence + 1;
        forge_checkpoint(&root, &inputs, &inserts, &deletes)?;
        assert_eq!(
            verify(&publisher, &inputs, pin).as_ref(),
            Some(error),
            "case {number}"
        );
        fs::remove_dir_all(root.join("checkpoints").join(next.to_string()))?;
    }
    Ok(())
}

#[test]
fn a_reader_pinned_before_a_removal_accepts_the_dropped_keys() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    remove_report(&sandbox, &mut publisher, &inputs)?;
    let report = inputs.report.report_digest;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(Error::ReportRemoved(report))
    );
    Ok(())
}

#[test]
fn a_report_dropped_without_its_tombstone_is_refused() -> TestResult {
    let (sandbox, publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let key = manifest_key(1, 0, &inputs.report.report_digest);
    forge_checkpoint(
        &sandbox.path("store"),
        &inputs,
        &BTreeMap::new(),
        &BTreeSet::from([key]),
    )?;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(Error::CheckpointSetShrunk)
    );
    Ok(())
}

#[test]
fn a_missing_tombstone_file_is_a_mismatch_for_verification_and_republication() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let pin = remove_report(&sandbox, &mut publisher, &inputs)?;
    let report = inputs.report.report_digest;
    let removed = Some(Error::ReportRemoved(report));
    assert_eq!(inputs.publish(&mut publisher, pin).err(), removed);
    fs::remove_dir_all(sandbox.path("store/removals/7").join(hex(&report)))?;
    let mismatch = Some(Error::CheckpointEntryMismatch(StoreEntryV1::Removal {
        artifact_kind: ConformanceArtifactKindV1::Report,
        artifact_digest: report,
    }));
    assert_eq!(verify(&publisher, &inputs, pin), mismatch);
    assert_eq!(inputs.publish(&mut publisher, pin).err(), mismatch);
    Ok(())
}

/// The single subdirectory of `directory`.
fn only_entry(directory: &Path) -> TestResult<PathBuf> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            return Ok(entry.path());
        }
    }
    Err("no entry".into())
}

#[test]
fn a_deleted_or_oversized_bound_node_is_refused() -> TestResult {
    let (sandbox, publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let root = checkpoint_at(&sandbox.path("store"), pin.sequence)?
        .manifest_root
        .ok_or("no manifest")?;
    let node = sandbox
        .path("store/manifest")
        .join(hex(&root))
        .join("node.csn1");
    fs::write(&node, vec![0; (1 << 16) + 1])?;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(Error::ManifestNodeInvalid)
    );
    fs::remove_file(&node)?;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(Error::CheckpointEntryMismatch(StoreEntryV1::ManifestNode(
            root
        )))
    );
    Ok(())
}

#[test]
fn a_report_keeps_its_publication_trust_until_its_key_is_revoked() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let dropped = with_epoch(&inputs, |policy| {
        policy.report_signing_roots = vec![public_key(8)];
    })?;
    let pin = renew(&mut publisher, &dropped, sandbox.anchor()?, HISTORY_SEED)??;
    assert_eq!(verify(&publisher, &inputs, pin), None);
    let revoked = with_epoch(&dropped, |policy| {
        policy.revocation_set_root = revoke(&[(ConformanceRevocationKindV1::KeyId, key_id(7))]);
    })?;
    let pin = renew(&mut publisher, &revoked, pin, HISTORY_SEED)??;
    let refused = Some(Error::Attestation(ReportAttestationErrorV1::KeyAdmission(
        ConformanceKeyRefusalV1::Revoked,
    )));
    // The store holds the revocation set, so no caller's trust is needed to see it.
    assert_eq!(verify(&publisher, &inputs, pin), refused);
    let node = only_entry(&sandbox.path("store/trust-revocation"))?;
    fs::remove_dir_all(&node)?;
    assert!(matches!(
        verify(&publisher, &inputs, pin),
        Some(Error::CheckpointEntryMismatch(
            StoreEntryV1::RevocationNode(_)
        ))
    ));
    let first = *blake3::hash(&inputs.chain[0]).as_bytes();
    fs::remove_dir_all(sandbox.path("store/objects/trust-policy").join(hex(&first)))?;
    assert!(matches!(
        verify(&publisher, &inputs, pin),
        Some(Error::ObjectMissing(_))
    ));
    Ok(())
}

#[test]
fn an_index_naming_a_policy_that_is_not_on_the_chain_is_refused() -> TestResult {
    let (sandbox, publisher, inputs) = published()?;
    let digest = inputs.report.report_digest;
    let path = sandbox
        .path("store/reports")
        .join(hex(&digest))
        .join("index.cpi1");
    let mut index =
        pos_conformance::conformance_publication::ConformancePublicationIndexV1::from_canonical_cbor(
            &fs::read(&path)?,
        )?;
    index.trust_policy_object = [9; 32];
    index.record_digest = index.computed_record_digest();
    fs::write(path, index.to_canonical_cbor()?)?;
    let inserts = BTreeMap::from([(manifest_key(1, 0, &digest), index.record_digest)]);
    let pin = forge_checkpoint(&sandbox.path("store"), &inputs, &inserts, &BTreeSet::new())?;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(Error::PublicationTrustNotOnChain)
    );
    Ok(())
}

#[test]
fn many_epochs_and_many_revocations_verify() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let entries: Vec<(ConformanceRevocationKindV1, [u8; 32])> = (0..5000_u32)
        .map(|number| {
            let digest = *blake3::hash(&number.to_be_bytes()).as_bytes();
            (ConformanceRevocationKindV1::Report, digest)
        })
        .collect();
    let set = revoke(&entries);
    let mut many = inputs.clone();
    for _ in 0..70 {
        many = with_epoch(&many, |policy| policy.revocation_set_root = set)?;
    }
    let pin = renew(&mut publisher, &many, sandbox.anchor()?, HISTORY_SEED)??;
    assert_eq!(verify(&publisher, &inputs, pin), None);
    Ok(())
}

#[test]
fn a_planned_history_key_change_needs_no_checkpoint_of_the_new_key_first() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let both = with_epoch(&inputs, |policy| {
        policy.history_signing_roots = history_roots(&[HISTORY_SEED, NEW_SEED]);
    })?;
    let pin = renew(&mut publisher, &both, sandbox.anchor()?, HISTORY_SEED)??;
    let new_only = with_epoch(&both, |policy| {
        policy.history_signing_roots = history_roots(&[NEW_SEED]);
    })?;
    // Committed but not yet named, and it drops the pinned checkpoint's signer.
    assert_eq!(verify_with_trust(&publisher, &new_only, pin), None);
    let renewed = renew(&mut publisher, &new_only, pin, NEW_SEED)??;
    assert_eq!(verify(&publisher, &inputs, renewed), None);

    // A top signed by the old key above the pin, for a reader that holds the newest trust.
    let root = sandbox.path("store");
    fs::remove_dir_all(root.join("checkpoints").join(renewed.sequence.to_string()))?;
    plant(&root, successor(&root, pin.sequence)?, HISTORY_SEED)?;
    assert_eq!(verify(&publisher, &inputs, pin), None);
    assert_eq!(
        verify_with_trust(&publisher, &new_only, pin),
        Some(not_admitted(ConformanceKeyRefusalV1::UnknownRoot))
    );
    Ok(())
}

#[test]
fn a_compromised_history_key_is_revoked_and_replaced_from_its_own_pin() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let root = sandbox.path("store");
    let pin = sandbox.anchor()?;
    let forged = renew(&mut publisher, &inputs, pin, HISTORY_SEED)??;
    let forged_bytes = fs::read(checkpoint_path(&root, forged.sequence))?;
    fs::remove_dir_all(root.join("checkpoints").join(forged.sequence.to_string()))?;

    let replaced = with_epoch(&inputs, |policy| {
        policy.history_signing_roots = history_roots(&[NEW_SEED]);
        policy.revocation_set_root = revoke(&[
            (ConformanceRevocationKindV1::KeyId, key_id(HISTORY_SEED)),
            (
                ConformanceRevocationKindV1::Checkpoint,
                forged.checkpoint_digest,
            ),
        ]);
    })?;
    let renewed = renew(&mut publisher, &replaced, pin, NEW_SEED)??;
    assert_eq!(verify(&publisher, &inputs, renewed), None);

    // The old key signs above the new pin, naming the policy that still listed it.
    let mut above = successor(&root, renewed.sequence)?;
    above.current_trust_policy_object = *blake3::hash(&inputs.chain[0]).as_bytes();
    plant(&root, above, HISTORY_SEED)?;
    let revoked = not_admitted(ConformanceKeyRefusalV1::Revoked);
    assert_eq!(
        verify_with_trust(&publisher, &replaced, renewed),
        Some(revoked.clone())
    );
    // Without that trust the store offers only the old policy, which misses the pinned one.
    assert_eq!(
        verify(&publisher, &inputs, renewed),
        Some(Error::HistoryRolledBack)
    );

    // The forged checkpoint from a cache, over the old pin.
    fs::remove_dir_all(
        root.join("checkpoints")
            .join((renewed.sequence + 1).to_string()),
    )?;
    fs::write(checkpoint_path(&root, forged.sequence), forged_bytes)?;
    assert_eq!(verify_with_trust(&publisher, &replaced, pin), Some(revoked));
    Ok(())
}

#[test]
fn a_checkpoint_the_current_set_lists_is_refused_wherever_it_is_met() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let second = renew(&mut publisher, &inputs, pin, HISTORY_SEED)??;
    renew(&mut publisher, &inputs, second, HISTORY_SEED)??;
    for listed in [second, pin] {
        let revoked = with_epoch(&inputs, |policy| {
            policy.revocation_set_root = revoke(&[(
                ConformanceRevocationKindV1::Checkpoint,
                listed.checkpoint_digest,
            )]);
        })?;
        assert_eq!(
            verify_with_trust(&publisher, &revoked, pin),
            Some(Error::HistoryCheckpointRevoked),
            "{}",
            listed.sequence
        );
    }
    Ok(())
}

#[test]
fn every_port_failure_while_renewing_is_refused() -> TestResult {
    let inputs = Inputs::new()?;
    sweep(
        |_, _| Ok(()),
        |sandbox, publisher| {
            let anchor = sandbox.anchor().map_err(|_| Error::NotAStore)?;
            renew(publisher, &inputs, anchor, HISTORY_SEED).map_err(|_| Error::NotAStore)??;
            Ok(())
        },
    )
}

#[test]
fn a_checkpoint_record_cannot_name_a_store_id_with_a_tag_separator() -> TestResult {
    let sandbox = Sandbox::new()?;
    sandbox.store()?;
    let mut checkpoint = checkpoint_at(&sandbox.path("store"), 1)?;
    for (store_id, accepted) in [
        ("a-p-b", false),
        ("a-b-c", false),
        ("a/b", false),
        ("a..b", false),
        ("a.lock", false),
        ("a-p", true),
        ("a.b.lock", false),
        ("a.loc", true),
    ] {
        store_id.clone_into(&mut checkpoint.store_id);
        checkpoint.record_digest = checkpoint.computed_record_digest();
        let expected = if accepted {
            Ok(())
        } else {
            Err(ConformanceGovernanceErrorV1::FieldOutOfBounds)
        };
        assert_eq!(checkpoint.validate(), expected, "{store_id}");
    }
    Ok(())
}

#[test]
fn a_wrong_record_below_the_newest_checkpoint_is_refused() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let root = sandbox.path("store");
    let second = renew(&mut publisher, &inputs, pin, HISTORY_SEED)??;
    renew(&mut publisher, &inputs, second, HISTORY_SEED)??;
    let middle = checkpoint_at(&root, second.sequence)?;
    let top = checkpoint_at(&root, second.sequence + 1)?;
    let edits: [fn(&mut ConformanceHistoryCheckpointV1); 3] = [
        |checkpoint| checkpoint.sequence += 7,
        |checkpoint| "other-store".clone_into(&mut checkpoint.store_id),
        |checkpoint| checkpoint.store_nonce = [4; 32],
    ];
    for edit in edits {
        let mut wrong = middle.clone();
        edit(&mut wrong);
        let written = wrong.sequence;
        plant(&root, wrong, HISTORY_SEED)?;
        if written != second.sequence {
            let planted = checkpoint_path(&root, written);
            fs::rename(&planted, checkpoint_path(&root, second.sequence))?;
            fs::remove_dir(planted.parent().ok_or("no parent")?)?;
        }
        let mut linked = top.clone();
        linked.previous_checkpoint_digest =
            Some(anchor_at(&root, second.sequence)?.checkpoint_digest);
        plant(&root, linked, HISTORY_SEED)?;
        assert_eq!(
            verify(&publisher, &inputs, pin),
            Some(Error::HistoryCheckpointInvalid)
        );
    }
    Ok(())
}

/// A store that lists only its first checkpoint.
struct FirstOnly(FilesystemPublicationStoreV1);

impl ConformancePublicationStorePortV1 for FirstOnly {
    type WriterLock =
        <FilesystemPublicationStoreV1 as ConformancePublicationStorePortV1>::WriterLock;

    fn lock_writer(&mut self) -> Result<Self::WriterLock, Error> {
        self.0.lock_writer()
    }

    fn read(&self, entry: &StoreEntryV1, max_bytes: usize) -> Result<Option<Vec<u8>>, Error> {
        self.0.read(entry, max_bytes)
    }

    fn create(&mut self, entry: &StoreEntryV1, bytes: &[u8]) -> Result<CreateOutcomeV1, Error> {
        self.0.create(entry, bytes)
    }

    fn remove(&mut self, entry: &StoreEntryV1) -> Result<(), Error> {
        self.0.remove(entry)
    }

    fn checkpoint_sequences(&self) -> Result<Vec<u64>, Error> {
        Ok(vec![1])
    }
}

#[test]
fn a_listing_below_the_pin_never_replaces_the_pinned_checkpoint() -> TestResult {
    let (sandbox, _publisher, inputs) = published()?;
    let store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    let listed = ConformancePublisherV1::new(FirstOnly(store));
    let report = inputs.report.report_digest;
    let verified = listed.verify_published_report_v1(&report, inputs.pins, sandbox.anchor()?);
    assert!(verified.is_ok());
    Ok(())
}

#[test]
fn a_read_bound_at_the_largest_size_reads_the_whole_entry() -> TestResult {
    let sandbox = Sandbox::new()?;
    let store = sandbox.store()?;
    let read = store.read(&StoreEntryV1::Checkpoint(1), usize::MAX)?;
    assert!(read.is_some());
    Ok(())
}

#[test]
fn a_newer_manifest_that_changes_a_published_index_is_refused() -> TestResult {
    let (sandbox, publisher, inputs) = published()?;
    let pin = sandbox.anchor()?;
    let key = manifest_key(1, 0, &inputs.report.report_digest);
    forge_checkpoint(
        &sandbox.path("store"),
        &inputs,
        &BTreeMap::from([(key, [6; 32])]),
        &BTreeSet::new(),
    )?;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(Error::CheckpointSetShrunk)
    );
    Ok(())
}

#[test]
fn a_reader_pinned_at_a_later_epoch_reads_the_chain_back_to_the_first() -> TestResult {
    let (sandbox, mut publisher, inputs) = published()?;
    let mut later = with_epoch(&inputs, |_| {})?;
    let pin = renew(&mut publisher, &later, sandbox.anchor()?, HISTORY_SEED)??;
    later.pins.anchor.epoch = 2;
    later.pins.anchor.policy_digest = *blake3::hash(&later.chain[1]).as_bytes();
    assert_eq!(verify(&publisher, &later, pin), None);
    Ok(())
}

type Recorded = Rc<RefCell<Vec<[u8; 32]>>>;

/// A store that records the revocation nodes read and may fail every such read.
struct Watched {
    inner: FilesystemPublicationStoreV1,
    nodes: Recorded,
    fail_nodes: bool,
}

impl ConformancePublicationStorePortV1 for Watched {
    type WriterLock =
        <FilesystemPublicationStoreV1 as ConformancePublicationStorePortV1>::WriterLock;

    fn lock_writer(&mut self) -> Result<Self::WriterLock, Error> {
        self.inner.lock_writer()
    }

    fn read(&self, entry: &StoreEntryV1, max_bytes: usize) -> Result<Option<Vec<u8>>, Error> {
        if let StoreEntryV1::RevocationNode(digest) = entry {
            self.nodes.borrow_mut().push(*digest);
            if self.fail_nodes {
                return Err(Error::StoreRead);
            }
        }
        self.inner.read(entry, max_bytes)
    }

    fn create(&mut self, entry: &StoreEntryV1, bytes: &[u8]) -> Result<CreateOutcomeV1, Error> {
        self.inner.create(entry, bytes)
    }

    fn remove(&mut self, entry: &StoreEntryV1) -> Result<(), Error> {
        self.inner.remove(entry)
    }

    fn checkpoint_sequences(&self) -> Result<Vec<u64>, Error> {
        self.inner.checkpoint_sequences()
    }
}

/// A set that revokes `more` and enough other reports that it spans many nodes.
fn large_set(more: &[[u8; 32]]) -> Option<[u8; 32]> {
    let entries: Vec<(ConformanceRevocationKindV1, [u8; 32])> = (0..600_u32)
        .map(|number| *blake3::hash(&number.to_be_bytes()).as_bytes())
        .chain(more.iter().copied())
        .map(|digest| (ConformanceRevocationKindV1::Report, digest))
        .collect();
    revoke(&entries)
}

/// A store whose only policy revokes `large_set`, holding the standard report.
fn published_with_a_large_set() -> TestResult<(Sandbox, Inputs)> {
    let set = large_set(&[]);
    let sandbox = Sandbox::new()?;
    let mut inputs = Inputs::new()?.with_longer_trust()?;
    let previous = ConformanceTrustPolicyV1::from_canonical_cbor(&inputs.chain[0])?;
    let policy = policy_bytes(|policy| {
        *policy = previous.clone();
        policy.revocation_set_root = set;
    })?;
    inputs.pins.anchor.policy_digest = *blake3::hash(&policy).as_bytes();
    inputs.chain = vec![policy];
    let mut publisher = ConformancePublisherV1::new(sandbox.store_of(&inputs)?);
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    Ok((sandbox, inputs))
}

/// A publisher over the store the sandbox already holds.
fn reopened(sandbox: &Sandbox) -> TestResult<Publisher> {
    let store = FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?;
    Ok(ConformancePublisherV1::new(store))
}

fn watched(
    sandbox: &Sandbox,
    fail_nodes: bool,
) -> TestResult<(ConformancePublisherV1<Watched>, Recorded)> {
    let nodes = Recorded::default();
    let publisher = ConformancePublisherV1::new(Watched {
        inner: FilesystemPublicationStoreV1::open_v1(&sandbox.path("store"))?,
        nodes: Rc::clone(&nodes),
        fail_nodes,
    });
    Ok((publisher, nodes))
}

#[test]
fn a_verification_reads_only_the_revocation_nodes_its_lookups_need() -> TestResult {
    let (sandbox, inputs) = published_with_a_large_set()?;
    // An older pin, so that several links have their checkpoints looked up.
    let pin = sandbox.anchor()?;
    let mut writer = reopened(&sandbox)?;
    let above = renew(&mut writer, &inputs, pin, HISTORY_SEED)??;
    renew(&mut writer, &inputs, above, HISTORY_SEED)??;
    let (publisher, read) = watched(&sandbox, false)?;
    publisher.verify_published_report_v1(&inputs.report.report_digest, inputs.pins, pin)?;
    let stored = fs::read_dir(sandbox.path("store/trust-revocation"))?.count();
    let distinct: BTreeSet<[u8; 32]> = read.borrow().iter().copied().collect();
    assert!(stored > 100, "{stored}");
    assert!(
        !distinct.is_empty() && distinct.len() < 20,
        "{} of {stored}",
        distinct.len()
    );
    assert_eq!(read.borrow().len(), distinct.len(), "a node was read twice");
    Ok(())
}

#[test]
fn a_revoked_entry_below_the_root_of_a_stored_set_is_found() -> TestResult {
    let (sandbox, inputs) = published_with_a_large_set()?;
    let pin = sandbox.anchor()?;
    let revoked = with_epoch(&inputs, |policy| {
        policy.revocation_set_root = large_set(&[inputs.report.report_digest]);
    })?;
    let mut publisher = reopened(&sandbox)?;
    renew(&mut publisher, &revoked, pin, HISTORY_SEED)??;
    assert_eq!(
        verify(&publisher, &inputs, pin),
        Some(Error::Attestation(
            ReportAttestationErrorV1::ArtifactRevocation(
                ConformanceArtifactRefusalV1::RevokedReport
            )
        ))
    );
    Ok(())
}

#[test]
fn a_revocation_node_that_cannot_be_had_refuses_the_verification() -> TestResult {
    let (sandbox, inputs) = published_with_a_large_set()?;
    let pin = sandbox.anchor()?;
    let report = inputs.report.report_digest;
    let (failing, _) = watched(&sandbox, true)?;
    let refused = failing.verify_published_report_v1(&report, inputs.pins, pin);
    assert_eq!(refused.err(), Some(Error::StoreRead));

    for entry in fs::read_dir(sandbox.path("store/trust-revocation"))? {
        let node = entry?.path().join("node.csn1");
        if node.exists() {
            fs::write(node, vec![0; (1 << 16) + 1])?;
        }
    }
    let (publisher, _) = watched(&sandbox, false)?;
    let refused = publisher.verify_published_report_v1(&report, inputs.pins, pin);
    assert_eq!(refused.err(), Some(Error::ManifestNodeInvalid));
    Ok(())
}

#[test]
fn a_set_that_follows_a_policy_without_one_is_read_only_by_lookups() -> TestResult {
    let sandbox = Sandbox::new()?;
    let inputs = Inputs::new()?.with_longer_trust()?;
    let mut publisher = ConformancePublisherV1::new(sandbox.store_of(&inputs)?);
    inputs.publish(&mut publisher, sandbox.anchor()?)?;
    let revoking = with_epoch(&inputs, |policy| {
        policy.revocation_set_root = large_set(&[]);
    })?;
    let pin = sandbox.anchor()?;
    renew(&mut publisher, &revoking, pin, HISTORY_SEED)??;
    let (reader, read) = watched(&sandbox, false)?;
    reader.verify_published_report_v1(&inputs.report.report_digest, inputs.pins, pin)?;
    let stored = fs::read_dir(sandbox.path("store/trust-revocation"))?.count();
    let distinct: BTreeSet<[u8; 32]> = read.borrow().iter().copied().collect();
    assert!(stored > 100, "{stored}");
    assert!(
        !distinct.is_empty() && distinct.len() < 20,
        "{} of {stored}",
        distinct.len()
    );
    Ok(())
}

#[test]
fn damage_no_lookup_reaches_is_reported_only_by_a_refused_read() -> TestResult {
    let (sandbox, inputs) = published_with_a_large_set()?;
    let pin = sandbox.anchor()?;
    let digest = inputs.report.report_digest;
    let (reader, read) = watched(&sandbox, false)?;
    reader.verify_published_report_v1(&digest, inputs.pins, pin)?;
    let needed: BTreeSet<String> = read.borrow().iter().map(hex).collect();
    let mut unread = None;
    for entry in fs::read_dir(sandbox.path("store/trust-revocation"))? {
        let path = entry?.path();
        let name = path.file_name().and_then(|name| name.to_str());
        let name = name.ok_or("a name")?.to_owned();
        if path.is_dir() && !needed.contains(&name) {
            unread = Some((path, name));
        }
    }
    let (path, name) = unread.ok_or("every node was read")?;
    let node = path.join("node.csn1");

    fs::write(&node, b"not a node")?;
    reader.verify_published_report_v1(&digest, inputs.pins, pin)?;
    let refused = reader.verify_published_report_v1(&[9; 32], inputs.pins, pin);
    assert_eq!(refused.err(), Some(Error::ManifestNodeInvalid));

    fs::remove_file(&node)?;
    reader.verify_published_report_v1(&digest, inputs.pins, pin)?;
    let refused = reader.verify_published_report_v1(&[9; 32], inputs.pins, pin);
    assert!(matches!(
        refused.err(),
        Some(Error::CheckpointEntryMismatch(StoreEntryV1::RevocationNode(missing)))
            if hex(&missing) == name
    ));
    Ok(())
}
