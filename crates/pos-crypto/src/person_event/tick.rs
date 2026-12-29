//! `PTK1`: the node and edge rows of one Tick's record, under one derived key.
//! A sealer draws its salt itself and only a sealer encrypts, so that no caller
//! can choose a salt and repeat a nonce.

use std::fmt;

use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit};
use pos_core::{PersonRecordSaltV1, TimelineId};
use zeroize::Zeroizing;

#[cfg(any(test, feature = "test-support"))]
use super::row_salt;
use super::{SealedRowKeyV1, TAG_BYTES, VERSION};
use crate::person_record::{content_key, draw_salt, PersonKeyV1, PersonRecordErrorV1};
use crate::subject_cbor;
use crate::subject_ciphertext::nonzero_id;

const TICK_MAGIC: [u8; 4] = *b"PTK1";
const TICK_USE: u8 = 7;

/// The record whose rows share a key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PersonTickV1 {
    pub timeline: TimelineId,
    pub generation: u64,
    /// The Tick of the record.
    pub tick: u64,
}

/// The table of a row, which is part of its nonce.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersonTickTableV1 {
    Nodes,
    Edges,
}

impl PersonTickTableV1 {
    const fn code(self) -> u8 {
        match self {
            Self::Nodes => 1,
            Self::Edges => 2,
        }
    }
}

/// The key of one Tick's rows with the person, epoch and record it is for.
struct TickCipher {
    aes: Aes256Gcm,
    person: [u8; 16],
    epoch: u64,
    tick: PersonTickV1,
}

impl TickCipher {
    fn derive(
        key: PersonKeyV1<'_>,
        tick: PersonTickV1,
        salt: &PersonRecordSaltV1,
    ) -> Result<Self, PersonRecordErrorV1> {
        key.check()?;
        nonzero_id::<PersonRecordErrorV1>(tick.timeline.inner().to_bytes(), 5)?;
        content_key(key, TICK_USE, salt).map(|tick_key| Self {
            aes: Aes256Gcm::new((&*tick_key.0).into()),
            person: key.person.inner().to_bytes(),
            epoch: key.epoch,
            tick,
        })
    }

    /// The array of the eleven fields that a row authenticates.
    fn row_fields(
        &self,
        table: PersonTickTableV1,
        row_key: &SealedRowKeyV1,
        position: u64,
    ) -> Vec<u8> {
        let mut output = vec![0x8b];
        tick_fields(&mut output, &self.person, self.epoch, self.tick);
        subject_cbor::unsigned(&mut output, u64::from(table.code()));
        output.extend_from_slice(row_key.as_cbor());
        subject_cbor::unsigned(&mut output, position);
        output
    }
}

/// The first eight elements of a row, which all rows of one record share.
fn tick_fields(output: &mut Vec<u8>, person: &[u8; 16], epoch: u64, tick: PersonTickV1) {
    subject_cbor::byte_string(output, &TICK_MAGIC);
    subject_cbor::unsigned(output, VERSION);
    subject_cbor::byte_string(output, person);
    subject_cbor::unsigned(output, epoch);
    subject_cbor::unsigned(output, u64::from(TICK_USE));
    subject_cbor::byte_string(output, &tick.timeline.inner().to_bytes());
    subject_cbor::unsigned(output, tick.generation);
    subject_cbor::unsigned(output, tick.tick);
}

/// The table's number and the row's position: one nonce for each row of a Tick.
fn row_nonce(table: PersonTickTableV1, position: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[..4].copy_from_slice(&u32::from(table.code()).to_be_bytes());
    nonce[4..].copy_from_slice(&position.to_be_bytes());
    nonce
}

/// Encrypts the rows of one Tick's record while it is written.
pub struct PersonTickSealerV1 {
    cipher: TickCipher,
    salt: PersonRecordSaltV1,
    last_node: Option<u64>,
    last_edge: Option<u64>,
}

impl fmt::Debug for PersonTickSealerV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PersonTickSealerV1(<redacted>)")
    }
}

impl PersonTickSealerV1 {
    /// Derives the key of one Tick under a salt drawn from the operating
    /// system.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::InvalidField`] for a nil person (3),
    /// epoch zero (5) or a nil Timeline (5), and an entropy or derivation error.
    pub fn new(key: PersonKeyV1<'_>, tick: PersonTickV1) -> Result<Self, PersonRecordErrorV1> {
        Self::new_with_entropy(key, tick, getrandom::fill)
    }

    /// As [`Self::new`], but with a salt computed from the record's name, so
    /// that two equal test runs store equal bytes. Sealing other rows for the
    /// same record repeats a key and nonce.
    ///
    /// # Errors
    /// As [`Self::new`], without the entropy error.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_row_salt(
        key: PersonKeyV1<'_>,
        tick: PersonTickV1,
    ) -> Result<Self, PersonRecordErrorV1> {
        let mut identity = Vec::new();
        tick_fields(
            &mut identity,
            &key.person.inner().to_bytes(),
            key.epoch,
            tick,
        );
        Self::with_salt(key, tick, row_salt(&identity))
    }

    pub(super) fn new_with_entropy(
        key: PersonKeyV1<'_>,
        tick: PersonTickV1,
        fill: fn(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Self, PersonRecordErrorV1> {
        draw_salt(fill).and_then(|salt| Self::with_salt(key, tick, salt))
    }

    fn with_salt(
        key: PersonKeyV1<'_>,
        tick: PersonTickV1,
        salt: PersonRecordSaltV1,
    ) -> Result<Self, PersonRecordErrorV1> {
        TickCipher::derive(key, tick, &salt).map(|cipher| Self {
            cipher,
            salt,
            last_node: None,
            last_edge: None,
        })
    }

    /// The salt that the record's row stores, for its readers.
    #[must_use]
    pub const fn salt(&self) -> PersonRecordSaltV1 {
        self.salt
    }

    /// Encrypts one row and returns the ciphertext with its tag. The positions
    /// of each table must rise, so that no nonce is used twice.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::InvalidField`] (10) for a position that
    /// is not above the table's last one, and
    /// [`PersonRecordErrorV1::EncryptionFailed`].
    pub fn seal_row(
        &mut self,
        table: PersonTickTableV1,
        row_key: &SealedRowKeyV1,
        position: u64,
        values: &[u8],
    ) -> Result<Vec<u8>, PersonRecordErrorV1> {
        let associated_data = self.cipher.row_fields(table, row_key, position);
        let last = match table {
            PersonTickTableV1::Nodes => &mut self.last_node,
            PersonTickTableV1::Edges => &mut self.last_edge,
        };
        if last.is_some_and(|last| position <= last) {
            return Err(PersonRecordErrorV1::InvalidField { ordinal: 10 });
        }
        *last = Some(position);
        // Wiped if the row is not sealed: it holds the values until then.
        let mut sealed = Zeroizing::new(Vec::with_capacity(values.len() + TAG_BYTES));
        sealed.extend_from_slice(values);
        let nonce = row_nonce(table, position);
        self.cipher
            .aes
            .encrypt_inout_detached(
                (&nonce).into(),
                &associated_data,
                sealed.as_mut_slice().into(),
            )
            .map_err(|_| PersonRecordErrorV1::EncryptionFailed)
            .map(|tag| {
                sealed.extend_from_slice(&tag);
                std::mem::take(&mut *sealed)
            })
    }
}

/// Decrypts the rows of one Tick's record with its stored salt.
pub struct PersonTickOpenerV1(TickCipher);

impl fmt::Debug for PersonTickOpenerV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PersonTickOpenerV1(<redacted>)")
    }
}

impl PersonTickOpenerV1 {
    /// # Errors
    /// Returns [`PersonRecordErrorV1::InvalidField`] for a nil person (3),
    /// epoch zero (5) or a nil Timeline (5), and a derivation error.
    pub fn new(
        key: PersonKeyV1<'_>,
        tick: PersonTickV1,
        salt: &PersonRecordSaltV1,
    ) -> Result<Self, PersonRecordErrorV1> {
        TickCipher::derive(key, tick, salt).map(Self)
    }

    /// Opens one row.
    ///
    /// # Errors
    /// Returns [`PersonRecordErrorV1::InvalidField`] (0) for bytes shorter than
    /// a tag, and [`PersonRecordErrorV1::AuthenticationFailed`] for another key,
    /// salt, record, table, row or position, and for a changed byte; no
    /// plaintext is released on any error.
    pub fn open_row(
        &self,
        table: PersonTickTableV1,
        row_key: &SealedRowKeyV1,
        position: u64,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PersonRecordErrorV1> {
        let (body, tag) = sealed
            .split_last_chunk::<TAG_BYTES>()
            .ok_or(PersonRecordErrorV1::InvalidField { ordinal: 0 })?;
        let associated_data = self.0.row_fields(table, row_key, position);
        let mut values = Zeroizing::new(body.to_vec());
        let nonce = row_nonce(table, position);
        self.0
            .aes
            .decrypt_inout_detached(
                (&nonce).into(),
                &associated_data,
                values.as_mut_slice().into(),
                tag.into(),
            )
            .map_err(|_| PersonRecordErrorV1::AuthenticationFailed)
            .map(|()| values)
    }
}
