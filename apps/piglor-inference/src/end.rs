//! Why a connection with the Gateway ended. No message names a key or an id.

use pos_crypto::resident::channel::ResidentChannelRefusalV1;
use pos_resident_keys::ResidentKeyErrorV1;
use thiserror::Error;

/// Why a connection ended.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ConnectionEndV1 {
    #[error("the Gateway closed the connection")]
    Closed,
    #[error("{}", refusal_text(*.0))]
    Refused(ResidentChannelRefusalV1),
    #[error("a process of another user than the Gateway's connected")]
    WrongPeer,
    #[error("a message was malformed or of an unknown version")]
    Malformed,
    #[error("a message came out of turn")]
    OutOfTurn,
    #[error("an answer couldn't be sent")]
    NotAnswered,
    #[error(
        "there is a provenance key file, but the unit has no credential for it: check \
         LoadCredentialEncrypted and the credential file"
    )]
    NoCredential,
    #[error(transparent)]
    KeyFile(#[from] ResidentKeyErrorV1),
}

/// What the Gateway's check found, and what the operator can do about it.
fn refusal_text(refusal: ResidentChannelRefusalV1) -> String {
    match refusal {
        ResidentChannelRefusalV1::StoreDamaged => {
            "the database lacks the reason of a destruction: use another database".to_owned()
        }
        ResidentChannelRefusalV1::KeyFileLostOrOld => {
            "the provenance key file is lost or old: restore it, or start again".to_owned()
        }
        ResidentChannelRefusalV1::CopyNotOurs => {
            "the second place holds a copy that isn't ours to replace: restore from that copy, or \
             remove it from the second place"
                .to_owned()
        }
        ResidentChannelRefusalV1::DatabaseTooOld => {
            "the database is too old to know what to delete: use a newer database".to_owned()
        }
        ResidentChannelRefusalV1::UnknownHandedOutKeys(count) => format!(
            "{count} handed-out provenance keys have no row: put the right database back, or \
             confirm this one"
        ),
        ResidentChannelRefusalV1::KeysLost(count) => format!(
            "{count} active provenance keys are lost: put the right key file or database back, \
             restore, or start again"
        ),
    }
}
