//! Export seals: what a Subject Export keeps in the store so that a later
//! Replay has something to be compared with.
//!
//! A seal belongs to one subject and lives outside every Timeline. A store
//! keeps its content as a `PersonRowV1` under the subject's person key, and the
//! host's port encrypts and opens it. An erasure deletes the content and keeps
//! the ID and the subject, so the erasure's owner result can be derived again.

use std::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    EntityId, GatewayRevisionErasurePermitV1, GatewayRevisionErrorV1, GatewayRevisionTombstoneV1,
};

/// Most export seals, erased ones included, one subject holds and one batch
/// erasure names.
pub const EXPORT_SEALS_PER_SUBJECT_MAX_V1: usize = 4_096;

/// The most bytes of one seal's stored row.
pub const MAX_EXPORT_SEAL_ROW_BYTES: usize = 4 * 1024 * 1024;

/// The most bytes of one seal before it is encrypted, which leaves its row room
/// for the header and the tag.
pub const MAX_EXPORT_SEAL_BYTES: usize = MAX_EXPORT_SEAL_ROW_BYTES - 256;

/// Closed failures of the export seal port.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ExportSealErrorV1 {
    /// A draft or a stored seal is malformed.
    #[error("export seal record is invalid")]
    InvalidRecord,
    /// The store already holds a seal of this ID.
    #[error("export seal id is in use")]
    SealExists,
    /// The subject already holds [`EXPORT_SEALS_PER_SUBJECT_MAX_V1`] seals.
    #[error("export seal subject has reached its seal limit")]
    SubjectSealLimit,
    /// The subject's erasure holds it at or past its access freeze.
    #[error("export seal subject is frozen by an erasure")]
    SubjectFrozen,
    /// The subject has no active person key to encrypt the seal under.
    #[error("export seal subject has no active person key")]
    PersonKeyNotActive,
    /// The adapter cannot read or commit the seal.
    #[error("export seal store is unavailable")]
    Unavailable,
}

impl From<GatewayRevisionErrorV1> for ExportSealErrorV1 {
    /// A failure that seals share with revisions, as the seal port names it.
    fn from(error: GatewayRevisionErrorV1) -> Self {
        match error {
            GatewayRevisionErrorV1::InvalidRecord => Self::InvalidRecord,
            GatewayRevisionErrorV1::SubjectFrozen => Self::SubjectFrozen,
            GatewayRevisionErrorV1::PersonKeyNotActive => Self::PersonKeyNotActive,
            _ => Self::Unavailable,
        }
    }
}

/// Refuses a new seal once its subject holds the most seals.
///
/// # Errors
/// Returns [`ExportSealErrorV1::SubjectSealLimit`] once the subject holds
/// [`EXPORT_SEALS_PER_SUBJECT_MAX_V1`] seals.
pub const fn ensure_export_seal_capacity_v1(subject_seals: usize) -> Result<(), ExportSealErrorV1> {
    if subject_seals < EXPORT_SEALS_PER_SUBJECT_MAX_V1 {
        Ok(())
    } else {
        Err(ExportSealErrorV1::SubjectSealLimit)
    }
}

/// A seal to store. The host's port takes the seal's own bytes, a store the
/// encrypted row.
#[derive(Clone, Eq, PartialEq)]
pub struct ExportSealDraftV1 {
    seal_id: [u8; 16],
    subject: EntityId,
    content: Zeroizing<Vec<u8>>,
}

/// The debug form shows the content's length only.
impl fmt::Debug for ExportSealDraftV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExportSealDraftV1")
            .field("content_length", &self.content.len())
            .finish_non_exhaustive()
    }
}

impl ExportSealDraftV1 {
    /// The seal `seal_id` of `subject` with `content`.
    ///
    /// # Errors
    /// Returns [`ExportSealErrorV1::InvalidRecord`] for an ID of zeros, and for
    /// content that is empty or above [`MAX_EXPORT_SEAL_ROW_BYTES`].
    pub fn try_new(
        seal_id: [u8; 16],
        subject: EntityId,
        content: Vec<u8>,
    ) -> Result<Self, ExportSealErrorV1> {
        let content = Zeroizing::new(content);
        (seal_id != [0; 16] && (1..=MAX_EXPORT_SEAL_ROW_BYTES).contains(&content.len()))
            .then_some(Self {
                seal_id,
                subject,
                content,
            })
            .ok_or(ExportSealErrorV1::InvalidRecord)
    }

    /// The draft with `content` in place of its own.
    ///
    /// # Errors
    /// Returns the errors of [`Self::try_new`].
    pub fn with_content(self, content: Vec<u8>) -> Result<Self, ExportSealErrorV1> {
        Self::try_new(self.seal_id, self.subject, content)
    }

    /// The seal's ID.
    #[must_use]
    pub const fn seal_id(&self) -> [u8; 16] {
        self.seal_id
    }

    /// The entity whose export the seal belongs to.
    #[must_use]
    pub const fn subject(&self) -> EntityId {
        self.subject
    }

    /// The content bytes to commit.
    #[must_use]
    pub fn content(&self) -> &[u8] {
        &self.content
    }
}

/// What a stored seal holds now.
#[derive(Clone, Eq, PartialEq)]
pub enum ExportSealStateV1 {
    /// The seal's content.
    Present(Zeroizing<Vec<u8>>),
    /// An erasure has taken the content, or the key that opens it.
    Erased,
}

/// The debug form shows the content's length only.
impl fmt::Debug for ExportSealStateV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Present(content) => formatter
                .debug_struct("Present")
                .field("content_length", &content.len())
                .finish(),
            Self::Erased => formatter.write_str("Erased"),
        }
    }
}

/// Opaque capability to erase one seal's content.
#[derive(Debug)]
pub struct ExportSealErasurePermitV1 {
    seal_id: [u8; 16],
}

impl ExportSealErasurePermitV1 {
    /// The seal the permit erases.
    #[must_use]
    pub const fn seal_id(&self) -> [u8; 16] {
        self.seal_id
    }
}

/// Host-composition owner of the seal erasure capability.
///
/// Constructing this value declares that the caller is the trusted composition
/// root of the store it erases from, as for
/// [`crate::GatewayRevisionErasureHostV1`].
#[derive(Debug)]
pub struct ExportSealErasureHostV1 {
    _composition_root: (),
}

impl ExportSealErasureHostV1 {
    /// Declare the trusted composition root.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            _composition_root: (),
        }
    }

    /// Authorize erasing the content of seal `seal_id`.
    #[must_use]
    pub const fn authorize_erasure(&self, seal_id: [u8; 16]) -> ExportSealErasurePermitV1 {
        ExportSealErasurePermitV1 { seal_id }
    }
}

impl Default for ExportSealErasureHostV1 {
    fn default() -> Self {
        Self::new()
    }
}

/// The seal IDs a batch erasure names, in permit order.
///
/// # Errors
/// Returns [`ExportSealErrorV1::InvalidRecord`] for more than
/// [`EXPORT_SEALS_PER_SUBJECT_MAX_V1`] permits.
pub fn export_seal_erasure_ids_v1(
    permits: &[ExportSealErasurePermitV1],
) -> Result<Vec<[u8; 16]>, ExportSealErrorV1> {
    (permits.len() <= EXPORT_SEALS_PER_SUBJECT_MAX_V1)
        .then(|| {
            permits
                .iter()
                .map(ExportSealErasurePermitV1::seal_id)
                .collect()
        })
        .ok_or(ExportSealErrorV1::InvalidRecord)
}

/// What one erasure of a subject's revisions and seals answers, each list in
/// the order of its permits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErasedSubjectContentV1 {
    /// The tombstone of each revision, none for an unknown one.
    pub revisions: Vec<Option<GatewayRevisionTombstoneV1>>,
    /// Whether the store holds each seal, whose content is now gone.
    pub seals: Vec<bool>,
}

/// Store port for export seals.
///
/// Every commit and erasure is one durable store transaction. A store keeps a
/// seal's content as a `PersonRowV1` under its subject's person key. The host's
/// port encrypts a draft's content on commit and opens a stored row on load, so
/// a row whose key is not active reads as erased there; a store itself answers
/// only what its rows hold.
pub trait ExportSealPortV1 {
    /// Store a new seal.
    ///
    /// A store admits only a `PersonRowV1` of the draft's subject and seal ID
    /// whose key the registry holds as active. The host's port refuses a
    /// subject that an erasure holds, and content above
    /// [`MAX_EXPORT_SEAL_BYTES`].
    ///
    /// # Errors
    /// Returns [`ExportSealErrorV1::SealExists`],
    /// [`ExportSealErrorV1::SubjectSealLimit`],
    /// [`ExportSealErrorV1::SubjectFrozen`],
    /// [`ExportSealErrorV1::PersonKeyNotActive`], or a closed invalid-record
    /// or unavailable error.
    fn commit_export_seal(&mut self, draft: ExportSealDraftV1) -> Result<(), ExportSealErrorV1>;

    /// The state of seal `seal_id` if it is `subject`'s. Another subject's seal
    /// reads as absent.
    ///
    /// # Errors
    /// Returns a closed invalid-record or unavailable error. A key that cannot
    /// be used for a moment is unavailable, never erased.
    fn load_export_seal_of(
        &self,
        seal_id: [u8; 16],
        subject: EntityId,
    ) -> Result<Option<ExportSealStateV1>, ExportSealErrorV1>;

    /// The IDs of every seal of `subject`, erased ones included, ascending, at
    /// most `maximum + 1` of them: a longer answer than `maximum` tells the
    /// caller the set is over its limit.
    ///
    /// # Errors
    /// Returns a closed invalid-record or unavailable error.
    fn export_seals_of_subject(
        &self,
        subject: EntityId,
        maximum: usize,
    ) -> Result<Vec<[u8; 16]>, ExportSealErrorV1>;

    /// Erase the permits' revisions and the content of the permits' seals in
    /// one transaction: either everything is erased or nothing is. A revision
    /// is erased as
    /// [`crate::GatewayRevisionPortV1::erase_gateway_revision`] does. A seal
    /// keeps its ID and subject.
    ///
    /// # Errors
    /// Returns [`ExportSealErrorV1::InvalidRecord`] for more permits of one
    /// kind than a subject holds, or a closed invalid-record or unavailable
    /// error.
    fn erase_subject_content(
        &mut self,
        revisions: Vec<GatewayRevisionErasurePermitV1>,
        seals: Vec<ExportSealErasurePermitV1>,
    ) -> Result<ErasedSubjectContentV1, ExportSealErrorV1>;
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    const ID: [u8; 16] = [7; 16];

    fn subject() -> EntityId {
        EntityId::from_ulid(ulid::Ulid::from_bytes([1; 16]))
    }

    #[test]
    fn a_draft_holds_1_to_the_most_bytes_under_a_nonzero_id() -> Result<(), ExportSealErrorV1> {
        assert_eq!(MAX_EXPORT_SEAL_ROW_BYTES, 4_194_304);
        assert_eq!(MAX_EXPORT_SEAL_BYTES, 4_194_048);
        let draft = ExportSealDraftV1::try_new(ID, subject(), vec![5])?;
        assert_eq!(draft.seal_id(), ID);
        assert_eq!(draft.subject(), subject());
        assert_eq!(draft.content(), [5]);
        let largest = draft.with_content(vec![0; MAX_EXPORT_SEAL_ROW_BYTES])?;
        assert_eq!(largest.content().len(), MAX_EXPORT_SEAL_ROW_BYTES);
        let refused = Err(ExportSealErrorV1::InvalidRecord);
        assert_eq!(largest.clone().with_content(Vec::new()), refused);
        let over = vec![0; MAX_EXPORT_SEAL_ROW_BYTES + 1];
        assert_eq!(largest.with_content(over), refused);
        assert_eq!(
            ExportSealDraftV1::try_new([0; 16], subject(), vec![5]),
            refused
        );
        Ok(())
    }

    #[test]
    fn debug_forms_show_no_content() -> Result<(), ExportSealErrorV1> {
        let draft = ExportSealDraftV1::try_new(ID, subject(), vec![222; 3])?;
        assert_eq!(
            format!("{draft:?}"),
            "ExportSealDraftV1 { content_length: 3, .. }"
        );
        let present = ExportSealStateV1::Present(Zeroizing::new(vec![222; 2]));
        assert_eq!(format!("{present:?}"), "Present { content_length: 2 }");
        assert_eq!(format!("{:?}", ExportSealStateV1::Erased), "Erased");
        Ok(())
    }

    #[test]
    fn a_subject_takes_no_seal_past_the_limit() {
        assert_eq!(ensure_export_seal_capacity_v1(0), Ok(()));
        assert_eq!(ensure_export_seal_capacity_v1(4_095), Ok(()));
        for held in [4_096, 4_097] {
            assert_eq!(
                ensure_export_seal_capacity_v1(held),
                Err(ExportSealErrorV1::SubjectSealLimit)
            );
        }
    }

    #[test]
    fn a_batch_erasure_names_at_most_a_subjects_seals() {
        for host in [
            ExportSealErasureHostV1::new(),
            ExportSealErasureHostV1::default(),
        ] {
            let permits: Vec<_> = (0..4_096).map(|_| host.authorize_erasure(ID)).collect();
            assert_eq!(
                export_seal_erasure_ids_v1(&permits).map(|ids| (ids.len(), ids[0])),
                Ok((4_096, ID))
            );
            let over: Vec<_> = (0..4_097).map(|_| host.authorize_erasure(ID)).collect();
            assert_eq!(
                export_seal_erasure_ids_v1(&over),
                Err(ExportSealErrorV1::InvalidRecord)
            );
        }
    }

    #[test]
    fn shared_failures_keep_their_meaning() {
        for (revision, seal) in [
            (
                GatewayRevisionErrorV1::InvalidRecord,
                ExportSealErrorV1::InvalidRecord,
            ),
            (
                GatewayRevisionErrorV1::SubjectFrozen,
                ExportSealErrorV1::SubjectFrozen,
            ),
            (
                GatewayRevisionErrorV1::PersonKeyNotActive,
                ExportSealErrorV1::PersonKeyNotActive,
            ),
            (
                GatewayRevisionErrorV1::Unavailable,
                ExportSealErrorV1::Unavailable,
            ),
            (
                GatewayRevisionErrorV1::ParentNotHead,
                ExportSealErrorV1::Unavailable,
            ),
        ] {
            assert_eq!(ExportSealErrorV1::from(revision), seal);
        }
    }
}
