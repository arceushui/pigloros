//! One run of `provision-local-principal`.
//!
//! It records the root grant, opens the consent Timeline and, once resident
//! keys are on, appends one consent grant for each entry of the document, with
//! its purpose under the subject's person key, and then commits the
//! consent-bound grants. Every step is an exact retry of itself, so a run that
//! stopped is run again with the same document.

use std::io;
use std::path::{Path, PathBuf};

use pos_core::{
    CanonicalBytes, ConsentGrantAppendV1, ConsentGrantPolicyV1, CoreError, EntityId, KeyIdentityV1,
    KeyRegistrationV1, KeyRegistryStateV1, ResidentHolderV1, ResidentKeyAssignmentV1,
    ResidentKeyStateV1, ResidentRoleV1, Seq, TimelineEventEnvelopeInputV1, TimelineEventEnvelopeV1,
};
use pos_crypto::consent_grant::{
    consent_policy_public_header, consent_purpose_plaintext, ConsentGrantPayloadV1,
    ConsentPurposeCiphertextV1,
};
use pos_crypto::key_roles::{sign_timeline_event_for_registered_role, SigningKeyMaterial};
use pos_local_erasure_loader::provision_credentials::ProvisionCredentialsV1;
use pos_local_erasure_loader::LocalErasureTrustSourceV1;
use pos_resident_keys::{ResidentKeyErrorV1, ResidentKeyHolder, ResidentStartRefusalV1};
use pos_runtime::ErasureExecutionHostV1;
use thiserror::Error;
use zeroize::Zeroizing;

use super::{
    admit_writer, commit_consented, commit_root, local_principal_consent_timeline,
    open_consent_timeline, provision_next_phase, recorded_history, ConsentHistoryItem,
    ConsentPlanV1, ExpectedConsentV1, LocalPrincipalErrorV1, LocalPrincipalProvisionV1,
    LOCAL_PRINCIPAL_CREDENTIAL_NAME, MAX_LOCAL_PRINCIPAL_CREDENTIAL_BYTES,
};
use crate::gateway_signer::{
    active_gateway_signer_epoch_v1, gateway_revocation_signer_identity_v1,
};
use crate::resident_keys::served_credential_name;
use crate::resident_service::{
    in_host_store, notes_a_key_file, ResidentPathsV1, ResidentPlaceRunnerV1, ResidentServeErrorV1,
    ResidentSourceV1,
};
use crate::startup::erasure_host_failure;

/// The epoch under which a store without a Gateway signer registers one.
const FIRST_SIGNER_EPOCH: u64 = 1;

/// What a run of `provision-local-principal` left to do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvisionOutcomeV1 {
    /// The store records everything that the document names.
    Done,
    /// Without resident keys, the document's consent grants are still to be
    /// recorded.
    ConsentsWaiting,
}

/// Why a run records no consent grant.
///
/// No message names a person, a key or a path.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
enum ConsentRecordingErrorV1 {
    #[error(
        "the store records consent grants, but there is no resident key file any more; put it \
         back or restore it"
    )]
    KeysGone,
    #[error("the erasure authority isn't available: run provision-local-erasure again")]
    NoErasureIdentity,
    #[error(
        "the unit has no credential for the Gateway's signing key: check \
         pigloros.gateway-revocation-signer"
    )]
    NoSigner,
    #[error("the signing key credential isn't a 32-byte seed")]
    NotASeed,
    #[error("the signing key credential isn't the seed of the Gateway's registered signer")]
    OtherSigner,
    #[error("the resident key file is in use: stop the Gateway and run this again")]
    GatewayRunning,
    #[error("an erasure is running: run this again once it has finished")]
    ErasureRunning,
    #[error("an erasure has to be repeated before consents can be recorded: ask for it again")]
    ErasureToRepeat,
    #[error(
        "no person key is ready: start the Gateway so that it confirms a copy of the key file, \
         stop it and run this again"
    )]
    NoReadyKey,
}

/// The registered identity that signs the grants, with its key.
struct GrantSignerKeyV1 {
    identity: KeyIdentityV1,
    material: SigningKeyMaterial,
}

/// Provision the Local Principal of the systemd credentials in
/// `credential_directory` into the `SQLite` store at `sqlite_path`; an exact
/// retry succeeds unchanged.
///
/// The directory holds [`LOCAL_PRINCIPAL_CREDENTIAL_NAME`], and the signer,
/// resident key and Local erasure trust credentials once the run needs them.
/// `second_place` is the second place of the resident keys, as for `serve`.
///
/// # Errors
/// Returns an error when a credential is unavailable or invalid, or when the
/// store cannot be opened or provisioned.
pub fn provision_local_principal_from_credentials(
    sqlite_path: &str,
    credential_directory: &Path,
    second_place: Option<&Path>,
) -> io::Result<ProvisionOutcomeV1> {
    provision_from(
        sqlite_path,
        &LocalErasureTrustSourceV1::deployment(Some(credential_directory.to_path_buf())),
        &ResidentSourceV1 {
            paths: ResidentPathsV1::default(),
            database: PathBuf::from(sqlite_path),
            credential_directory: credential_directory.to_path_buf(),
            second_place: second_place.map(Path::to_path_buf),
            bundle_expiry: 0,
            place: ResidentPlaceRunnerV1::default(),
        },
    )
}

/// The run against the trust state of `trust` and the resident keys of `keys`.
///
/// It opens the store through Local erasure recovery when it has an erasure
/// identity, so that an erasure that has finished doesn't stop it.
pub(crate) fn provision_from(
    sqlite_path: &str,
    trust: &LocalErasureTrustSourceV1,
    keys: &ResidentSourceV1,
) -> io::Result<ProvisionOutcomeV1> {
    let credentials = ProvisionCredentialsV1::open(
        trust,
        (
            LOCAL_PRINCIPAL_CREDENTIAL_NAME,
            MAX_LOCAL_PRINCIPAL_CREDENTIAL_BYTES,
        ),
    )
    .map_err(io::Error::other)?;
    let provision = std::str::from_utf8(&credentials.document)
        .map_err(io::Error::other)
        .and_then(|text| LocalPrincipalProvisionV1::from_toml(text).map_err(io::Error::other))?;
    // An offline writer: under the shared mode lock, attach the store's
    // binding before writing; it never binds.
    let _lock = crate::mode_profile::GatewayModeStoreLockV1::shared(sqlite_path)
        .map_err(io::Error::other)?;
    let noted = notes_a_key_file(sqlite_path).map_err(io::Error::other)?;
    let composition = named(
        "reading the Local erasure authority",
        credentials
            .composition(sqlite_path)
            .map_err(io::Error::other),
    )?;
    let seed = credentials
        .revocation_signer_seed
        .as_deref()
        .map(Vec::as_slice);
    named(
        "opening the store",
        crate::startup::open_recovered_erasure_host(
            pos_store::StoreConfig::Sqlite {
                path: sqlite_path.to_owned(),
            },
            crate::startup::GatewayHostStoreV1::Standard,
            &composition,
        ),
    )
    .and_then(|mut host| {
        admit_writer(&mut host, &provision).and_then(|()| match &provision.consent {
            None => provision_next_phase(&mut host, &provision).map(|()| ProvisionOutcomeV1::Done),
            Some(plan) => consented(&mut host, &provision, plan, keys, (noted, seed)),
        })
    })
}

/// Record the consents of `plan` as far as the store's keys allow, on a store
/// that `noted` says whether it notes a key file.
fn consented(
    host: &mut ErasureExecutionHostV1,
    provision: &LocalPrincipalProvisionV1,
    plan: &ConsentPlanV1,
    keys: &ResidentSourceV1,
    (noted, seed): (bool, Option<&[u8]>),
) -> io::Result<ProvisionOutcomeV1> {
    let there = keys.key_file_there();
    if noted && !there {
        return Err(io::Error::other(ResidentServeErrorV1::Refused(
            ResidentStartRefusalV1::KeyFileLostOrOld,
        )));
    }
    if there && served_credential_name(&keys.credential_directory).is_none() {
        return Err(io::Error::other(ResidentServeErrorV1::NoCredential));
    }
    let (items, recorded) = read_recorded(host, plan)?;
    if recorded == plan.expected.len() {
        return commit(host, provision, plan, &items).map(|()| ProvisionOutcomeV1::Done);
    }
    match (there, recorded) {
        (true, _) => {
            record_grants(host, provision, plan, keys, seed).map(|()| ProvisionOutcomeV1::Done)
        }
        (false, 0) => named("opening the consent Timeline", open_consent_timeline(host))
            .and_then(|()| named("recording the Principal", commit_root(host, provision)))
            .map(|()| ProvisionOutcomeV1::ConsentsWaiting),
        (false, _) => Err(io::Error::other(ConsentRecordingErrorV1::KeysGone)),
    }
}

/// `result` with the step of the run before its error, since a store failure
/// says nothing of where it happened.
fn named<T>(step: &str, result: io::Result<T>) -> io::Result<T> {
    result.map_err(|error| io::Error::new(error.kind(), format!("{step}: {error}")))
}

/// The verified consent history.
fn history(host: &mut ErasureExecutionHostV1) -> io::Result<Vec<ConsentHistoryItem>> {
    named(
        "reading the consent history",
        recorded_history(host).map_err(io::Error::other),
    )
}

/// Commit the root grant and the consent-bound grants built from `items`.
fn commit(
    host: &mut ErasureExecutionHostV1,
    provision: &LocalPrincipalProvisionV1,
    plan: &ConsentPlanV1,
    items: &[ConsentHistoryItem],
) -> io::Result<()> {
    named(
        "committing the consent grants",
        commit_consented(host, provision, plan, items),
    )
}

/// The verified consent history, and how many of the consents of `plan` it
/// records.
fn read_recorded(
    host: &mut ErasureExecutionHostV1,
    plan: &ConsentPlanV1,
) -> io::Result<(Vec<ConsentHistoryItem>, usize)> {
    history(host).and_then(|items| {
        plan.recorded(&items)
            .map(|recorded| (items, recorded))
            .map_err(io::Error::other)
    })
}

/// Append the grants that aren't recorded yet and commit the consent-bound
/// grants. A refusal after the start's plan is applied, as for an erasure to
/// repeat or a missing ready key, keeps what was written for the next run.
fn record_grants(
    host: &mut ErasureExecutionHostV1,
    provision: &LocalPrincipalProvisionV1,
    plan: &ConsentPlanV1,
    keys: &ResidentSourceV1,
    seed: Option<&[u8]>,
) -> io::Result<()> {
    // Also refuses a store without an erasure identity, which the start check
    // below can't read.
    refuse_running_erasure(host)?;
    let material = signing_material(seed)?;
    named("reading the key registry", key_registry(host))
        .and_then(|registry| registered(&registry, &material).map_err(io::Error::other))?;
    let start = keys
        .checked(host)
        .and_then(|start| {
            start.ok_or(ResidentServeErrorV1::Refused(
                ResidentStartRefusalV1::KeyFileLostOrOld,
            ))
        })
        .map_err(refused_start)?;
    // Another run may have written since this host opened, and its grants must
    // not be appended again. Under the key file's lock: if the consent Timeline
    // existed at the open, the host refuses this read. It has to come before
    // `open_consent_timeline`, whose new snapshot accepts new Events. If the
    // Timeline didn't exist, this read finds nothing without asking the store,
    // and `open_consent_timeline` is refused, because the Timelines changed.
    // The start's plan notes the erasures to repeat, so it is applied before
    // the first grant.
    let (recorded, (mut holder, awaits_repeat)) =
        read_recorded(host, plan).and_then(|(_, recorded)| {
            named(
                "applying the start of the resident keys",
                start.apply(host).map_err(io::Error::other),
            )
            .map(|started| (recorded, started))
        })?;
    if awaits_repeat {
        return Err(io::Error::other(ConsentRecordingErrorV1::ErasureToRepeat));
    }
    let signer = named("opening the consent Timeline", open_consent_timeline(host))
        .and_then(|()| named("registering the signer", register_signer(host, material)))?;
    plan.expected
        .iter()
        .zip(&plan.governed)
        .skip(recorded)
        .filter_map(|(expected, governed)| {
            governed
                .first()
                .map(|operation| (expected, operation.purpose()))
        })
        .try_for_each(|(expected, purpose)| {
            named(
                "assigning a person key",
                person_key(host, &mut holder, expected.subject),
            )
            .and_then(|key| {
                named(
                    "appending a consent grant",
                    append_grant(host, &holder, &signer, key, (expected, purpose)),
                )
            })
        })?;
    // This records the root grant too, and it has to be the run's only commit
    // of grants: a store connection takes the permits of one registry host.
    history(host).and_then(|items| commit(host, provision, plan, &items))
}

/// A key file that another process holds is the running Gateway's.
fn refused_start(error: ResidentServeErrorV1) -> io::Error {
    if error == ResidentServeErrorV1::KeyFile(ResidentKeyErrorV1::Busy) {
        io::Error::other(ConsentRecordingErrorV1::GatewayRunning)
    } else {
        io::Error::other(error)
    }
}

/// Refuse while any erasure still holds its subject. A store without an
/// erasure identity can't say, and is refused too.
fn refuse_running_erasure(host: &mut ErasureExecutionHostV1) -> io::Result<()> {
    host.command_sender()
        .and_then(|mut sender| sender.erasure_is_running())
        .map_err(|_| io::Error::other(ConsentRecordingErrorV1::NoErasureIdentity))
        .and_then(|running| {
            (!running)
                .then_some(())
                .ok_or_else(|| io::Error::other(ConsentRecordingErrorV1::ErasureRunning))
        })
}

/// The signing key of the signer credential's seed.
fn signing_material(seed: Option<&[u8]>) -> io::Result<SigningKeyMaterial> {
    seed.ok_or(ConsentRecordingErrorV1::NoSigner)
        .and_then(|seed| <&[u8; 32]>::try_from(seed).map_err(|_| ConsentRecordingErrorV1::NotASeed))
        .map(SigningKeyMaterial::from_seed)
        .map_err(io::Error::other)
}

fn key_registry(host: &mut ErasureExecutionHostV1) -> io::Result<KeyRegistryStateV1> {
    host.read_sender()
        .and_then(|mut sender| sender.key_registry())
        .map(Option::unwrap_or_default)
        .map_err(erasure_host_failure)
}

/// `registry` with `material` as the Gateway signer at its active epoch, or at
/// the first one. Another key under that identity is refused.
fn registered(
    registry: &KeyRegistryStateV1,
    material: &SigningKeyMaterial,
) -> Result<(KeyIdentityV1, KeyRegistryStateV1), ConsentRecordingErrorV1> {
    let identity = gateway_revocation_signer_identity_v1(
        active_gateway_signer_epoch_v1(registry).unwrap_or(FIRST_SIGNER_EPOCH),
    );
    let mut next = registry.clone();
    next.register_key(KeyRegistrationV1::new(
        identity,
        material.material_digest(),
        Some(material.public_verification_key()),
    ))
    .map(|_| (identity, next))
    .map_err(|_| ConsentRecordingErrorV1::OtherSigner)
}

/// Register the signer, unless the store has it already.
fn register_signer(
    host: &mut ErasureExecutionHostV1,
    material: SigningKeyMaterial,
) -> io::Result<GrantSignerKeyV1> {
    key_registry(host)
        .and_then(|registry| registered(&registry, &material).map_err(io::Error::other))
        .and_then(|(identity, next)| {
            host.command_sender()
                .and_then(|mut sender| {
                    sender.save_key_registry(local_principal_consent_timeline(), &next)
                })
                .map_err(erasure_host_failure)
                .map(|()| GrantSignerKeyV1 { identity, material })
        })
}

/// The id and epoch of `person`'s active person key, if they have one.
fn active_person_key(
    host: &mut ErasureExecutionHostV1,
    person: EntityId,
) -> io::Result<Option<([u8; 16], u64)>> {
    in_host_store(host, |rows| {
        rows.resident_keys(ResidentHolderV1::Gateway, ResidentKeyStateV1::Active)
    })
    .map_err(io::Error::other)
    .map(|rows| {
        rows.iter().find_map(|row| match row.assignment {
            ResidentKeyAssignmentV1::PersonData { person: of, epoch } if of == person => {
                Some((row.key_id, epoch))
            }
            _ => None,
        })
    })
}

/// The person key of `person`, assigned now if they have none, and marked as
/// handed out.
fn person_key(
    host: &mut ErasureExecutionHostV1,
    holder: &mut ResidentKeyHolder,
    person: EntityId,
) -> io::Result<([u8; 16], u64)> {
    active_person_key(host, person)
        .and_then(|found| {
            found.map_or_else(
                || {
                    assign_ready_key(host, holder, person)
                        .and_then(|()| active_person_key(host, person))
                },
                |key| Ok(Some(key)),
            )
        })
        .and_then(|key| key.ok_or_else(|| io::Error::other(ConsentRecordingErrorV1::NoReadyKey)))
        .and_then(|key| {
            // A key that isn't reserved is marked already.
            holder
                .mark_handed_out(key.0)
                .or_else(|error| {
                    (error == ResidentKeyErrorV1::UnknownKey)
                        .then_some(())
                        .ok_or(error)
                })
                .map(|()| key)
                .map_err(io::Error::other)
        })
}

/// Assign `person` a ready person key, if one is left.
fn assign_ready_key(
    host: &mut ErasureExecutionHostV1,
    holder: &mut ResidentKeyHolder,
    person: EntityId,
) -> io::Result<()> {
    holder
        .make_keys()
        .and_then(|_| holder.take_ready(ResidentRoleV1::PersonData))
        .map_err(io::Error::other)
        .and_then(|taken| taken.map_or(Ok(()), |key_id| assign_key(host, holder, key_id, person)))
}

fn assign_key(
    host: &mut ErasureExecutionHostV1,
    holder: &ResidentKeyHolder,
    key_id: [u8; 16],
    person: EntityId,
) -> io::Result<()> {
    holder
        .reserved_material_digest(key_id)
        .map_err(io::Error::other)
        .and_then(|digest| {
            host.command_sender()
                .and_then(|mut sender| sender.assign_resident_person_key(key_id, person, digest))
                .map_err(erasure_host_failure)
        })
}

/// Append the grant of one consent, in a transaction of its own.
fn append_grant(
    host: &mut ErasureExecutionHostV1,
    holder: &ResidentKeyHolder,
    signer: &GrantSignerKeyV1,
    (key_id, epoch): ([u8; 16], u64),
    (expected, purpose): (&ExpectedConsentV1, &str),
) -> io::Result<()> {
    consent_purpose_plaintext(purpose)
        .map(Zeroizing::new)
        .map_err(io::Error::other)
        // The registry is read anew, since an earlier step may have changed it.
        .and_then(|plaintext| key_registry(host).map(|registry| (plaintext, registry)))
        .and_then(|(plaintext, registry)| {
            let grant = ConsentGrantAppendV1 {
                timeline: local_principal_consent_timeline(),
                expected_registry: &registry,
                signer: signer.identity,
                grantor: expected.subject,
                person_key_epoch: epoch,
            };
            let mut build_payload = |input: &TimelineEventEnvelopeInputV1| {
                grant_payload(holder, (key_id, epoch), (expected, &plaintext), input)
            };
            let mut sign_event = |registry: &mut KeyRegistryStateV1,
                                  envelope: &TimelineEventEnvelopeV1,
                                  payload: &CanonicalBytes| {
                sign_timeline_event_for_registered_role(
                    registry,
                    &signer.material,
                    envelope,
                    payload,
                )
                .ok()
                .ok_or(CoreError::SignatureVerificationFailed)
            };
            host.command_sender()
                .and_then(|mut sender| {
                    sender.append_consent_grant(&grant, &mut build_payload, &mut sign_event)
                })
                .map(drop)
                .map_err(erasure_host_failure)
        })
}

/// The payload of the grant that the Event of `input` records, with `purpose`
/// under the person key.
fn grant_payload(
    holder: &ResidentKeyHolder,
    (key_id, epoch): ([u8; 16], u64),
    (expected, purpose): (&ExpectedConsentV1, &[u8]),
    input: &TimelineEventEnvelopeInputV1,
) -> Result<CanonicalBytes, CoreError> {
    let policy = expected.policy(input.origin_logical_seq);
    consent_policy_public_header(&policy)
        .ok()
        .and_then(|header| {
            holder
                .with_keys(&[key_id], |lent| {
                    lent.seal_consent_purpose(epoch, input, &header, purpose)
                })
                .ok()
                .and_then(Result::ok)
        })
        .and_then(|sealed| {
            ConsentGrantPayloadV1::new(policy, ConsentPurposeCiphertextV1::Person(sealed)).ok()
        })
        .map(|payload| CanonicalBytes::from_vec(payload.as_bytes().to_vec()))
        .ok_or(CoreError::ArtifactUnavailable)
}

impl ExpectedConsentV1 {
    /// The clear terms of this consent's grant as the Event at `seq`.
    const fn policy(&self, seq: Seq) -> ConsentGrantPolicyV1 {
        ConsentGrantPolicyV1 {
            subject_id: self.subject,
            grantee_id: self.grantee,
            purpose_digest: self.purpose_digest,
            modalities: 0,
            min_geo_resolution: 0,
            fork_permitted: self.fork_permitted,
            export_permitted: self.export_permitted,
            retention_days: 0,
            expiry_secs: 0,
            grant_seq: seq.as_u64(),
        }
    }
}

impl ConsentPlanV1 {
    /// How many of the document's consents `items` records: its grants must be
    /// the document's first ones, in order. A withdrawn grant counts.
    fn recorded(&self, items: &[ConsentHistoryItem]) -> Result<usize, LocalPrincipalErrorV1> {
        let grants = items
            .iter()
            .filter_map(ConsentHistoryItem::grant)
            .collect::<Vec<_>>();
        let first = grants.len() <= self.expected.len()
            && grants
                .iter()
                .zip(&self.expected)
                .all(|((_, policy), expected)| expected.matches(policy));
        first
            .then_some(grants.len())
            .ok_or(LocalPrincipalErrorV1::Conflict)
    }
}
