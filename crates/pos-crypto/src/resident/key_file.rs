//! The key file: `RKS1`, the part that the copy also holds, the part that
//! stays on the host, and their encryption as `RKE1`.

mod codec;
mod rules;

use std::collections::BTreeSet;
use std::fmt;

use aes_gcm_siv::{AeadInOut, Aes256GcmSiv, KeyInit};
use pos_core::{
    EntityId, ErasureReferenceV1, EventId, Hash, ResidentEndCauseV1, ResidentErasureClassV1,
    ResidentHolderV1, ResidentRoleV1, TimelineId, WallTime,
};
use ulid::Ulid;
use zeroize::Zeroizing;

use super::keys::{ResidentKeyV1, ResidentRecoveryPublicKeyV1, ResidentSigningSeedV1};
use super::{
    encoded, entropy, expected, holder_of, measured, read_magic, Cbor, Out, ResidentErrorV1,
};

pub(super) use codec::{
    read_deletion, read_entry, read_ids, read_optional, read_pair, read_ulid,
    read_unnumbered_entry, write_deletion, write_ids, write_log, write_optional, write_pair,
    write_unnumbered_entry,
};
pub(super) use rules::check_log;

/// The longest key file that a reader accepts.
pub const MAX_RESIDENT_KEY_FILE_BYTES: usize = 67_108_864;
/// The most keys that one file holds, those kept out of the copy included.
pub const MAX_RESIDENT_KEYS: usize = 65_536;
/// What one log number without a note of when it was first held will add.
const FIRST_HELD_NOTE_BYTES: usize = 19;

const FILE_MAGIC: [u8; 4] = *b"RKF1";
const SEALED_MAGIC: [u8; 4] = *b"RKE1";
const TAG_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;

/// A key of a file and its role.
#[derive(Clone, Debug)]
pub struct ResidentKeyEntryV1 {
    pub role: ResidentRoleV1,
    pub key: ResidentKeyV1,
}

/// What one deletion log entry records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResidentDeletionV1 {
    PermissionEnded {
        room: EntityId,
        person: EntityId,
        key_id: Option<[u8; 16]>,
        grant_timeline: TimelineId,
        grant_event: EventId,
        grant_digest: Hash,
        cause: ResidentEndCauseV1,
    },
    RetentionEnded {
        room: EntityId,
        key_ids: Vec<[u8; 16]>,
    },
    Erasure {
        person: EntityId,
        key_ids: Vec<[u8; 16]>,
        erasure_id: Ulid,
        request_digest: ErasureReferenceV1,
        class: ResidentErasureClassV1,
    },
}

/// One entry of the deletion log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResidentLogEntryV1 {
    /// The number of the file under which the entry was written.
    pub number: u64,
    /// When the permission or retention ended or the erasure was frozen.
    pub time: WallTime,
    pub deletion: ResidentDeletionV1,
}

/// `RKS1`, the part of a key file that its copy also holds.
#[derive(Clone)]
pub struct ResidentSharedPartV1 {
    pub holder: ResidentHolderV1,
    pub file_id: [u8; 16],
    pub number: u64,
    pub keys: Vec<ResidentKeyEntryV1>,
    pub log: Vec<ResidentLogEntryV1>,
    pub dropped_through: u64,
    pub check_code: Option<[u8; 5]>,
}

impl fmt::Debug for ResidentSharedPartV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResidentSharedPartV1")
            .field("holder", &self.holder)
            .field("file_id", &self.file_id)
            .field("number", &self.number)
            .field("keys", &self.keys)
            .field("log", &self.log)
            .field("dropped_through", &self.dropped_through)
            .field("check_code", &self.check_code.map(|_| "<redacted>"))
            .finish()
    }
}

/// The number and digest of a copy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentCopyNoteV1 {
    pub number: u64,
    pub digest: [u8; 32],
}

/// When a confirmed copy first held the log entries of one number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentFirstHeldV1 {
    pub number: u64,
    pub time: WallTime,
}

/// The number and time of a receipt for this file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentReceiptNoteV1 {
    pub number: u64,
    pub time: WallTime,
}

/// What a holder needs to write copies.
#[derive(Clone, Debug)]
pub struct ResidentBackupV1 {
    pub signing_seed: ResidentSigningSeedV1,
    pub recovery_public_key: ResidentRecoveryPublicKeyV1,
}

/// The part of a key file that stays on the host.
#[derive(Clone, Debug)]
pub struct ResidentHostPartV1 {
    pub kept_out_keys: Vec<ResidentKeyEntryV1>,
    pub handed_out: Vec<[u8; 16]>,
    pub confirmed_copy: Option<ResidentCopyNoteV1>,
    pub begun_copies: Vec<ResidentCopyNoteV1>,
    pub held_keys: Vec<[u8; 16]>,
    pub first_held: Vec<ResidentFirstHeldV1>,
    pub check_code_entered: bool,
    pub receipt: Option<ResidentReceiptNoteV1>,
    pub just_restored: bool,
    pub backup: Option<ResidentBackupV1>,
}

/// The content of one holder's key file.
///
/// The lists may be in any order; they are sorted as they are written.
#[derive(Clone, Debug)]
pub struct ResidentKeyFileV1 {
    pub shared: ResidentSharedPartV1,
    pub host: ResidentHostPartV1,
}

impl ResidentKeyFileV1 {
    /// Encrypts the file under the holder's file key and a fresh nonce.
    ///
    /// # Errors
    /// Returns [`ResidentErrorV1::BoundsExceeded`] for a file above 64 MiB,
    /// the error of the first rule that the content breaks, and an entropy or
    /// encryption error. Nothing is returned that a reader would refuse.
    pub fn seal(&self, file_key: &[u8; 32]) -> Result<Vec<u8>, ResidentErrorV1> {
        self.seal_with_entropy(file_key, getrandom::fill)
    }

    pub(crate) fn seal_with_entropy(
        &self,
        file_key: &[u8; 32],
        fill: fn(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Vec<u8>, ResidentErrorV1> {
        entropy(fill).and_then(|nonce| self.seal_with_nonce(file_key, &nonce))
    }

    pub(crate) fn seal_with_nonce(
        &self,
        file_key: &[u8; 32],
        nonce: &[u8; NONCE_BYTES],
    ) -> Result<Vec<u8>, ResidentErrorV1> {
        let plaintext = self.plaintext()?;
        let holder = self.shared.holder;
        let associated_data = encoded(|out| write_sealed_prefix(out, 4, holder, nonce));
        let mut sealed = Zeroizing::new([plaintext.as_slice(), &[0; TAG_BYTES]].concat());
        let content = &mut sealed[..plaintext.len()];
        let cipher = Aes256GcmSiv::new(file_key.into());
        cipher
            .encrypt_inout_detached(nonce.into(), &associated_data, content.into())
            .or(Err(ResidentErrorV1::EncryptionFailed))
            .map(|tag| {
                sealed[plaintext.len()..].copy_from_slice(&tag);
                let file = encoded(|out| {
                    write_sealed_prefix(out, 5, holder, nonce);
                    out.byte_string(&sealed);
                });
                file.to_vec()
            })
    }

    /// Decrypts and checks a key file of the expected holder.
    ///
    /// # Errors
    /// Returns an encoding, bounds or field error for bytes that are no
    /// `RKE1` of a valid `RKF1`, [`ResidentErrorV1::ContextMismatch`] for
    /// another holder and [`ResidentErrorV1::AuthenticationFailed`] when the
    /// tag does not verify.
    pub fn open(
        bytes: &[u8],
        file_key: &[u8; 32],
        holder: ResidentHolderV1,
    ) -> Result<Self, ResidentErrorV1> {
        if bytes.len() > MAX_RESIDENT_KEY_FILE_BYTES {
            return Err(ResidentErrorV1::BoundsExceeded);
        }
        let mut reader = Cbor::new(bytes);
        read_magic(&mut reader, 5, SEALED_MAGIC)?;
        let outer = holder_of(reader.unsigned()?)?;
        let nonce = reader.bytes::<NONCE_BYTES>()?;
        let prefix_end = reader.offset();
        let sealed = reader.byte_string(MAX_RESIDENT_KEY_FILE_BYTES)?;
        reader.finish()?;
        expected(&outer, &holder)?;
        let (content, tag) = sealed
            .split_last_chunk::<TAG_BYTES>()
            .ok_or(ResidentErrorV1::InvalidField)?;
        // The associated data is the first four elements as their own array.
        let mut associated_data = bytes[..prefix_end].to_vec();
        associated_data[0] = 0x84;
        let mut plaintext = Zeroizing::new(content.to_vec());
        Aes256GcmSiv::new(file_key.into())
            .decrypt_inout_detached(
                (&nonce).into(),
                &associated_data,
                plaintext.as_mut_slice().into(),
                tag.into(),
            )
            .map_err(|_| ResidentErrorV1::AuthenticationFailed)?;
        let file = Self::from_plaintext(&plaintext)?;
        expected(&file.shared.holder, &holder)?;
        Ok(file)
    }

    /// The length of the file on disk.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        let sealed = measured(|out| self.write(out)) + TAG_BYTES;
        let framing = measured(|out| {
            write_sealed_head(out, 5, self.shared.holder);
            out.head(2, sealed as u64);
        });
        framing + NONCE_BYTES + sealed
    }

    /// The length that decides whether a log entry still fits: the file's,
    /// and room for each note of when a log number was first held that is
    /// still to be written.
    #[must_use]
    pub fn counted_len(&self) -> usize {
        // Both lists can be very long, so the notes are looked up in a set.
        let noted: BTreeSet<u64> = self
            .host
            .first_held
            .iter()
            .map(|note| note.number)
            .collect();
        let mut unnoted: Vec<u64> = self
            .shared
            .log
            .iter()
            .map(|entry| entry.number)
            .filter(|number| !noted.contains(number))
            .collect();
        unnoted.sort_unstable();
        unnoted.dedup();
        self.encoded_len() + FIRST_HELD_NOTE_BYTES * unnoted.len()
    }

    /// The `RKF1` bytes, checked by the rules of a reader.
    pub(crate) fn plaintext(&self) -> Result<Zeroizing<Vec<u8>>, ResidentErrorV1> {
        if self.encoded_len() > MAX_RESIDENT_KEY_FILE_BYTES {
            return Err(ResidentErrorV1::BoundsExceeded);
        }
        let bytes = encoded(|out| self.write(out));
        Self::from_plaintext(&bytes).map(|_| bytes)
    }

    pub(crate) fn from_plaintext(bytes: &[u8]) -> Result<Self, ResidentErrorV1> {
        let mut reader = Cbor::new(bytes);
        read_magic(&mut reader, 4, FILE_MAGIC)?;
        let shared = codec::read_shared(&mut reader)?;
        let host = codec::read_host(&mut reader)?;
        reader.finish()?;
        rules::check_shared(&shared)?;
        rules::check_host(&shared, &host)?;
        Ok(Self { shared, host })
    }

    fn write(&self, out: &mut Out) {
        out.magic(4, FILE_MAGIC);
        codec::write_shared(out, &self.shared);
        codec::write_host(out, &self.host);
    }
}

/// The elements of `RKE1` up to the bytes of its nonce.
fn write_sealed_head(out: &mut Out, members: usize, holder: ResidentHolderV1) {
    out.magic(members, SEALED_MAGIC);
    out.unsigned(u64::from(holder.code()));
    out.head(2, NONCE_BYTES as u64);
}

fn write_sealed_prefix(
    out: &mut Out,
    members: usize,
    holder: ResidentHolderV1,
    nonce: &[u8; NONCE_BYTES],
) {
    write_sealed_head(out, members, holder);
    out.raw(nonce);
}

/// The bytes of a log entry without its number, which starting again changes.
pub(super) fn unnumbered_entry(entry: &ResidentLogEntryV1) -> Zeroizing<Vec<u8>> {
    encoded(|out| codec::write_unnumbered_entry(out, entry.time, &entry.deletion))
}

/// The `RKS1` bytes of a shared part that has already been checked.
pub(crate) fn encode_shared(shared: &ResidentSharedPartV1) -> Zeroizing<Vec<u8>> {
    encoded(|out| codec::write_shared(out, shared))
}

/// A shared part from its own `RKS1` bytes, checked by every rule.
pub(crate) fn decode_shared(bytes: &[u8]) -> Result<ResidentSharedPartV1, ResidentErrorV1> {
    let mut reader = Cbor::new(bytes);
    let shared = codec::read_shared(&mut reader)?;
    reader.finish()?;
    rules::check_shared(&shared).map(|()| shared)
}
