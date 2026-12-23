//! The `grant-consent` command.

use pos_core::{ConsentGrantPolicyV1, EntityId, TimelineId};
use pos_crypto::consent_grant::{
    consent_policy_public_header, consent_purpose_digest, consent_purpose_plaintext,
};
use pos_crypto::key_roles::SigningKeyMaterial;
use pos_local_erasure_loader::local_principal::local_principal_consent_timeline;
use pos_owner_adapter::ceremony::unlock_subject;
use pos_store::sqlite::owner_store_adapters::timeline_exists;
use pos_store::subject_data_consumer::owner_consent_write::{
    append_owner_consent_grant, ConsentGrantTermsV1, OwnerConsentGrantAppendV1,
};
use pos_store::subject_data_consumer::{SubjectDataConsumerErrorV1, SubjectKeyringV1};
use serde::{Deserialize, Deserializer};
use ulid::Ulid;
use zeroize::Zeroizing;

use crate::command::Request;
use crate::env::{read_input, Env};
use crate::error::CliError;
use crate::host::bridge;
use crate::session::Session;
use crate::subject;

/// The most bytes of policy document the command reads.
const MAX_DOCUMENT_BYTES: usize = 65_536;

/// The most grants one document may hold.
const MAX_GRANTS: usize = 16;

/// The document: one `[consent]` table.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    consent: ConsentTable,
}

/// The `[consent]` table: who consents, to whom, and the grants in order.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsentTable {
    subject: String,
    grantee: String,
    grants: Vec<GrantEntry>,
}

/// A purpose text, wiped when dropped.
///
/// The TOML parser's own buffers and the standard stream buffers of the
/// process are outside this command and cannot be wiped.
struct Purpose(Zeroizing<String>);

impl<'de> Deserialize<'de> for Purpose {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|text| Self(Zeroizing::new(text)))
    }
}

/// One `[[consent.grants]]` entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantEntry {
    purpose: Purpose,
    modalities: u8,
    min_geo_resolution: u8,
    fork_permitted: bool,
    export_permitted: bool,
    retention_days: u16,
    expiry_secs: u32,
}

/// One validated grant: its clear terms and its secret purpose.
struct Grant {
    terms: ConsentGrantTermsV1,
    purpose: Zeroizing<String>,
}

/// What every grant of one run shares.
struct Context {
    timeline: TimelineId,
    epoch: u64,
    signing: SigningKeyMaterial,
    keys: SubjectKeyringV1,
}

/// Append every grant of the policy document on standard input, in order.
///
/// The grants go to the Local Principal's consent Timeline under its
/// well-known identity, which the Gateway creates when it provisions the
/// Principal; the command never creates it.
///
/// # Errors
/// Returns `StdinIsTerminal`, `InputTooLarge` or `InputUnreadable` for the
/// input, `InvalidDocument` for a document that is not valid, the session's
/// refusals, `SubjectUnavailable` when the subject does not own exactly one
/// root Timeline or the consent Timeline does not exist, `RegistryRefused` for
/// a subject without a key, `StoreUnavailable` once the store's mode binding
/// moved under an append or is refused, `CeremonyFailed` and `WriteRefused` for a grant
/// that is not written. Grants before a failed one stay written, and running
/// the same document again skips them.
///
/// Each grant is a request of its own, with its own ceremony and nonce, which
/// the policy allows; a ceremony per grant is therefore not batched.
pub fn run<E: Env>(env: &mut E, request: &Request) -> Result<(), CliError> {
    let input = read_input(env, MAX_DOCUMENT_BYTES)?;
    let grants = parse(&input, request.subject)?;
    Session::with(env, request, |env, session| {
        let mut context = session
            .follow_mode_binding()
            .and_then(|()| resolve(session, request.subject))?;
        grants.iter().zip(0_u32..).try_for_each(|(grant, ordinal)| {
            grant_one(
                env,
                session,
                (request, &mut context),
                &input,
                (grant, ordinal),
            )
        })
    })
}

fn parse(bytes: &[u8], subject: EntityId) -> Result<Vec<Grant>, CliError> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| toml::from_str::<Document>(text).ok())
        .map(|document| document.consent)
        .filter(|table| (1..=MAX_GRANTS).contains(&table.grants.len()))
        .and_then(|table| {
            entity(&table.subject)
                .filter(|named| *named == subject)
                .and_then(|_| entity(&table.grantee))
                .map(|grantee| (grantee, table.grants))
        })
        .ok_or(CliError::InvalidDocument)
        .and_then(|(grantee, entries)| {
            entries
                .into_iter()
                .map(|entry| grant(subject, grantee, entry))
                .collect()
        })
}

fn entity(text: &str) -> Option<EntityId> {
    Ulid::from_string(text).ok().map(EntityId::from_ulid)
}

/// Validate one entry as the owner write API will, so that no grant of a
/// document that cannot be written completely is written.
fn grant(subject: EntityId, grantee: EntityId, entry: GrantEntry) -> Result<Grant, CliError> {
    let terms = ConsentGrantTermsV1 {
        grantee_id: grantee,
        modalities: entry.modalities,
        min_geo_resolution: entry.min_geo_resolution,
        fork_permitted: entry.fork_permitted,
        export_permitted: entry.export_permitted,
        retention_days: entry.retention_days,
        expiry_secs: entry.expiry_secs,
    };
    let purpose = entry.purpose.0;
    consent_purpose_plaintext(&purpose)
        .ok()
        .map(Zeroizing::new)
        .map(|plaintext| consent_purpose_digest(subject, grantee, &plaintext))
        .and_then(|purpose_digest| {
            consent_policy_public_header(&ConsentGrantPolicyV1 {
                subject_id: subject,
                grantee_id: grantee,
                purpose_digest,
                modalities: terms.modalities,
                min_geo_resolution: terms.min_geo_resolution,
                fork_permitted: terms.fork_permitted,
                export_permitted: terms.export_permitted,
                retention_days: terms.retention_days,
                expiry_secs: terms.expiry_secs,
                grant_seq: 1,
            })
            .ok()
        })
        .map(|_| Grant { terms, purpose })
        .ok_or(CliError::InvalidDocument)
}

/// The consent Timeline, the epoch of the subject's active key and the owner's signing key.
fn resolve(session: &mut Session, subject: EntityId) -> Result<Context, CliError> {
    let timeline = grant_target(session, subject)?;
    subject::signer(session, subject).map(|signer| Context {
        timeline,
        epoch: signer.epoch,
        signing: signer.signing,
        keys: signer.keys,
    })
}

/// The consent Timeline, once the subject is known to own exactly one root.
///
/// The grant does not go to that root; the lookup is a precondition only.
fn grant_target(session: &mut Session, subject: EntityId) -> Result<TimelineId, CliError> {
    subject::root_timeline(session, subject).and_then(|_| consent_timeline(session))
}

/// The Local Principal's consent Timeline, which must already exist.
fn consent_timeline(session: &mut Session) -> Result<TimelineId, CliError> {
    let timeline = local_principal_consent_timeline();
    session
        .root()
        .seams()
        .store
        .guarded(|binding| timeline_exists(binding, timeline))
        .ok()
        .and_then(Result::ok)
        .filter(|exists| *exists)
        .map(|_| timeline)
        .ok_or(CliError::SubjectUnavailable)
}

/// Unlock through one ceremony and append one grant.
fn grant_one<E: Env>(
    env: &mut E,
    session: &mut Session,
    (request, context): (&Request, &mut Context),
    document: &[u8],
    (grant, ordinal): (&Grant, u32),
) -> Result<(), CliError> {
    session
        .follow_mode_binding()
        .and_then(|()| unlock(env, session, request, context))?;
    let seams = session.root().seams();
    let mut nonces = seams.nonces;
    let outcome = append_owner_consent_grant(
        seams.store,
        &mut context.keys,
        &mut nonces,
        seams.mac_key,
        &OwnerConsentGrantAppendV1 {
            timeline_id: context.timeline,
            epoch: context.epoch,
            terms: grant.terms,
            purpose: grant.purpose.as_str(),
            grant_ordinal: ordinal,
            document,
            permit: seams.permit,
            signing: &context.signing,
        },
    )
    .map(|_| ())
    .map_err(|_| session.refused_append());
    context.keys.lock(context.epoch);
    outcome
}

/// Hold the subject's active root in the context's keyring, opened through one
/// ceremony.
fn unlock<E: Env>(
    env: &mut E,
    session: &mut Session,
    request: &Request,
    context: &mut Context,
) -> Result<(), CliError> {
    let mut seams = session.root().seams();
    let entry = unlock_subject(&mut seams, request.subject_id(), context.epoch, || {
        bridge(env)
    })?;
    entry
        .install_into(&mut context.keys)
        .map_err(refused)
        .map(drop)
}

/// Every refusal of the keyring is one refused write.
const fn refused(_: SubjectDataConsumerErrorV1) -> CliError {
    CliError::WriteRefused
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
