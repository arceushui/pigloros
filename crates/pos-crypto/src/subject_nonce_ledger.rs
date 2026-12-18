use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::strict_cbor::{Reader, StrictCborError};
use crate::subject_cbor::{self, ROLE, VERSION};
use crate::subject_ciphertext::MAX_SUBJECT_NONCE_COUNTER;
use crate::subject_key::{parse_subject_owner_id, SubjectKeyUseV1, SUBJECT_OWNER_BYTES};

pub const MAX_SUBJECT_NONCE_LEDGER_BYTES: usize = 1_048_576;
pub const EXHAUSTED_SUBJECT_NONCE_COUNTER: u64 = MAX_SUBJECT_NONCE_COUNTER + 1;

const MAGIC: [u8; 4] = *b"SNL1";
const LINUX_STORE_FILE_TAG: u64 = 1;
const WINDOWS_STORE_FILE_TAG: u64 = 2;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum SubjectNonceLedgerErrorV1 {
    #[error("invalid SNL1 encoding")]
    InvalidEncoding,
    #[error("SNL1 bound exceeded")]
    BoundsExceeded,
    #[error("invalid SNL1 row")]
    InvalidRow,
    #[error("SNL1 identities are not strictly ordered")]
    InvalidOrder,
    #[error("unsupported SNL1 version")]
    UnsupportedVersion,
    #[error("unsupported SNL1 store-file tag")]
    UnsupportedPlatform,
    #[error("SNL1 row differs from its expected state")]
    RowMismatch,
    #[error("SNL1 counter exhausted")]
    CounterExhausted,
}

impl StrictCborError for SubjectNonceLedgerErrorV1 {
    fn invalid_encoding(_: u8) -> Self {
        Self::InvalidEncoding
    }

    fn bounds_exceeded(_: u8) -> Self {
        Self::BoundsExceeded
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubjectStoreFileIdV1 {
    Linux { device: u64, inode: u64 },
    Windows { volume_serial: u32, file_index: u64 },
}

impl SubjectStoreFileIdV1 {
    #[must_use]
    pub fn snl1_encoding(self) -> Vec<u8> {
        let mut output = Vec::new();
        append_store_file_id(&mut output, self);
        output
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectNonceLedgerRowV1 {
    pub owner_id: String,
    pub epoch: u64,
    pub root_material_digest: [u8; 32],
    pub store_file_id: SubjectStoreFileIdV1,
    pub data_next: u64,
    pub bootstrap_next: u64,
}

#[must_use]
pub fn sha256_evidence(bytes: &[u8]) -> Vec<u8> {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    digest.to_vec()
}

#[must_use]
pub fn subject_nonce_identity_key(owner_id: &str, epoch: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    subject_cbor::text(&mut bytes, owner_id);
    subject_cbor::unsigned(&mut bytes, u64::from(ROLE));
    subject_cbor::unsigned(&mut bytes, epoch);
    bytes
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbsentArtifactKindV1 {
    Wrap,
    Binding,
    Snl1Row,
}

impl AbsentArtifactKindV1 {
    const fn text(self) -> &'static str {
        match self {
            Self::Wrap => "wrap",
            Self::Binding => "binding",
            Self::Snl1Row => "snl1",
        }
    }
}

#[must_use]
pub fn absent_at_start_evidence(owner_id: &str, epoch: u64, kind: AbsentArtifactKindV1) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"pigloros/subject-key-absent-at-start/v1\0");
    hasher.update(&subject_nonce_identity_key(owner_id, epoch));
    hasher.update(&[0]);
    hasher.update(kind.text().as_bytes());
    hasher.finalize().as_bytes().to_vec()
}

impl SubjectNonceLedgerRowV1 {
    #[must_use]
    pub fn identity_key(&self) -> Vec<u8> {
        subject_nonce_identity_key(&self.owner_id, self.epoch)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectNonceLedgerV1 {
    rows: Vec<SubjectNonceLedgerRowV1>,
    bytes: Vec<u8>,
}

impl SubjectNonceLedgerV1 {
    /// # Errors
    /// Rejects invalid row values, repeated or descending identities, and a
    /// complete encoding above 1 MiB. Collection stops on the first refusal.
    pub fn new(
        rows: impl IntoIterator<Item = SubjectNonceLedgerRowV1>,
    ) -> Result<Self, SubjectNonceLedgerErrorV1> {
        let mut validated = Vec::new();
        let mut encoded_rows = Vec::new();
        let mut previous: Option<Vec<u8>> = None;
        for row in rows {
            validate_row(&row)?;
            let identity = row.identity_key();
            if previous.as_ref().is_some_and(|last| last >= &identity) {
                return Err(SubjectNonceLedgerErrorV1::InvalidOrder);
            }
            append_row(&mut encoded_rows, &row, &identity);
            if header(validated.len() + 1).len() + encoded_rows.len()
                > MAX_SUBJECT_NONCE_LEDGER_BYTES
            {
                return Err(SubjectNonceLedgerErrorV1::BoundsExceeded);
            }
            previous = Some(identity);
            validated.push(row);
        }
        let mut bytes = header(validated.len());
        bytes.extend_from_slice(&encoded_rows);
        Ok(Self {
            rows: validated,
            bytes,
        })
    }

    /// # Errors
    /// Returns a closed error for invalid framing, bounds, unsupported version
    /// or store-file tag, invalid row values, duplicate or unordered identities.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SubjectNonceLedgerErrorV1> {
        if bytes.len() > MAX_SUBJECT_NONCE_LEDGER_BYTES {
            return Err(SubjectNonceLedgerErrorV1::BoundsExceeded);
        }
        let mut reader = Reader::<SubjectNonceLedgerErrorV1>::new(bytes);
        reader.fixed_array(3)?;
        if reader.bytes::<4>()? != MAGIC {
            return Err(SubjectNonceLedgerErrorV1::InvalidEncoding);
        }
        if reader.unsigned()? != VERSION {
            return Err(SubjectNonceLedgerErrorV1::UnsupportedVersion);
        }
        let count = reader.array(MAX_SUBJECT_NONCE_LEDGER_BYTES)?;
        let mut rows = Vec::new();
        for _ in 0..count {
            rows.push(read_row(&mut reader)?);
        }
        reader.finish()?;
        Self::new(rows)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn rows(&self) -> impl ExactSizeIterator<Item = &SubjectNonceLedgerRowV1> {
        self.rows.iter()
    }

    /// # Errors
    /// Returns [`SubjectNonceLedgerErrorV1::RowMismatch`] when no exact row
    /// matches, [`SubjectNonceLedgerErrorV1::CounterExhausted`] for an exhausted
    /// selected domain, or [`SubjectNonceLedgerErrorV1::BoundsExceeded`] if
    /// counter encoding growth would exceed the complete 1 MiB file bound.
    pub fn advance_counter(
        &self,
        expected: &SubjectNonceLedgerRowV1,
        key_use: SubjectKeyUseV1,
    ) -> Result<Self, SubjectNonceLedgerErrorV1> {
        self.rows
            .iter()
            .position(|row| row == expected)
            .ok_or(SubjectNonceLedgerErrorV1::RowMismatch)
            .and_then(|index| {
                let mut rows = self.rows.clone();
                let selected = match key_use {
                    SubjectKeyUseV1::Data => &mut rows[index].data_next,
                    SubjectKeyUseV1::Bootstrap => &mut rows[index].bootstrap_next,
                };
                if *selected == EXHAUSTED_SUBJECT_NONCE_COUNTER {
                    return Err(SubjectNonceLedgerErrorV1::CounterExhausted);
                }
                *selected += 1;
                Self::new(rows)
            })
    }
}

fn validate_row(row: &SubjectNonceLedgerRowV1) -> Result<(), SubjectNonceLedgerErrorV1> {
    if parse_subject_owner_id(&row.owner_id).is_err()
        || row.epoch == 0
        || !(1..=EXHAUSTED_SUBJECT_NONCE_COUNTER).contains(&row.data_next)
        || !(1..=EXHAUSTED_SUBJECT_NONCE_COUNTER).contains(&row.bootstrap_next)
    {
        return Err(SubjectNonceLedgerErrorV1::InvalidRow);
    }
    Ok(())
}

fn header(rows: usize) -> Vec<u8> {
    let mut bytes = vec![0x83];
    subject_cbor::byte_string(&mut bytes, &MAGIC);
    subject_cbor::unsigned(&mut bytes, VERSION);
    subject_cbor::head(&mut bytes, 4, rows as u64);
    bytes
}

fn append_row(output: &mut Vec<u8>, row: &SubjectNonceLedgerRowV1, identity: &[u8]) {
    output.push(0x87);
    output.extend_from_slice(identity);
    subject_cbor::byte_string(output, &row.root_material_digest);
    append_store_file_id(output, row.store_file_id);
    subject_cbor::unsigned(output, row.data_next);
    subject_cbor::unsigned(output, row.bootstrap_next);
}

fn append_store_file_id(output: &mut Vec<u8>, store_file_id: SubjectStoreFileIdV1) {
    output.push(0x83);
    match store_file_id {
        SubjectStoreFileIdV1::Linux { device, inode } => {
            subject_cbor::unsigned(output, LINUX_STORE_FILE_TAG);
            subject_cbor::unsigned(output, device);
            subject_cbor::unsigned(output, inode);
        }
        SubjectStoreFileIdV1::Windows {
            volume_serial,
            file_index,
        } => {
            subject_cbor::unsigned(output, WINDOWS_STORE_FILE_TAG);
            subject_cbor::unsigned(output, u64::from(volume_serial));
            subject_cbor::unsigned(output, file_index);
        }
    }
}

fn read_row(
    reader: &mut Reader<'_, SubjectNonceLedgerErrorV1>,
) -> Result<SubjectNonceLedgerRowV1, SubjectNonceLedgerErrorV1> {
    reader.fixed_array(7)?;
    let owner_id = reader.text(SUBJECT_OWNER_BYTES)?.to_owned();
    if reader.unsigned()? != u64::from(ROLE) {
        return Err(SubjectNonceLedgerErrorV1::InvalidRow);
    }
    let epoch = reader.unsigned()?;
    let root_material_digest = reader.bytes()?;
    let store_file_id = read_store_file_id(reader)?;
    Ok(SubjectNonceLedgerRowV1 {
        owner_id,
        epoch,
        root_material_digest,
        store_file_id,
        data_next: reader.unsigned()?,
        bootstrap_next: reader.unsigned()?,
    })
}

fn read_store_file_id(
    reader: &mut Reader<'_, SubjectNonceLedgerErrorV1>,
) -> Result<SubjectStoreFileIdV1, SubjectNonceLedgerErrorV1> {
    reader.fixed_array(3)?;
    match reader.unsigned()? {
        LINUX_STORE_FILE_TAG => Ok(SubjectStoreFileIdV1::Linux {
            device: reader.unsigned()?,
            inode: reader.unsigned()?,
        }),
        WINDOWS_STORE_FILE_TAG => Ok(SubjectStoreFileIdV1::Windows {
            volume_serial: u32::try_from(reader.unsigned()?)
                .map_err(|_| SubjectNonceLedgerErrorV1::InvalidRow)?,
            file_index: reader.unsigned()?,
        }),
        _ => Err(SubjectNonceLedgerErrorV1::UnsupportedPlatform),
    }
}
