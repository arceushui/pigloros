//! The messages between the Gateway and the inference service, which holds the
//! provenance keys, and the files that one hands to the other's commands.
//!
//! Every document is canonical CBOR: an array of a magic, the version and its
//! members. No document has a place for a key, and what can't occur for the
//! inference service has no form here or is refused. Nothing here opens a
//! socket or a file.

mod answer;
mod files;
mod request;

use std::num::NonZeroU64;

use pos_core::{EntityId, ResidentNotedFileV1, WallTime};

use super::key_file::{read_optional, read_ulid, write_optional, ResidentDeletionV1};
use super::{
    ascending, encoded, length_prefixed, measured, read_id, require, Cbor, Out, ResidentErrorV1,
};

pub use answer::{
    ResidentChannelAnswerV1, ResidentChannelFileV1, ResidentChannelKeyV1, ResidentChannelPlaceV1,
    ResidentChannelStateV1,
};
pub use files::{ResidentInferenceFactsV1, ResidentLostKeysV1, ResidentSwitchOnFactsV1};
pub use request::{ResidentChannelFilePlanV1, ResidentChannelRefusalV1, ResidentChannelRequestV1};

/// The longest document: 65 MiB, without the 4 bytes of a frame's length. The
/// longest key file is 64 MiB, and what it says without its keys is shorter.
pub const MAX_RESIDENT_CHANNEL_BYTES: usize = 68_157_440;

/// A document as it crosses the socket: its length in 4 big-endian bytes, then
/// the document.
///
/// # Errors
/// Returns [`ResidentErrorV1::BoundsExceeded`] for an empty document and one
/// above 65 MiB.
pub fn resident_channel_frame_v1(document: &[u8]) -> Result<Vec<u8>, ResidentErrorV1> {
    bounded(document.len()).map(|_| {
        let mut frame = Vec::new();
        length_prefixed(&mut frame, document);
        frame
    })
}

/// The length of the document that follows these first 4 bytes of a frame.
///
/// # Errors
/// Returns [`ResidentErrorV1::BoundsExceeded`] for a length of zero and one
/// above 65 MiB, before anything of the document is read.
pub fn resident_channel_frame_length_v1(prefix: [u8; 4]) -> Result<usize, ResidentErrorV1> {
    usize::try_from(u32::from_be_bytes(prefix))
        .or(Err(ResidentErrorV1::BoundsExceeded))
        .and_then(bounded)
}

fn bounded(length: usize) -> Result<usize, ResidentErrorV1> {
    if (1..=MAX_RESIDENT_CHANNEL_BYTES).contains(&length) {
        Ok(length)
    } else {
        Err(ResidentErrorV1::BoundsExceeded)
    }
}

/// The bytes of a document that its own reader accepts.
fn written<T>(
    write: impl Fn(&mut Out),
    read: impl FnOnce(&[u8]) -> Result<T, ResidentErrorV1>,
) -> Result<Vec<u8>, ResidentErrorV1> {
    bounded(measured(&write)).and_then(|_| {
        let bytes = encoded(&write);
        read(bytes.as_slice()).map(|_| bytes.to_vec())
    })
}

/// Reads a whole document.
fn document<T>(
    bytes: &[u8],
    read: impl FnOnce(&mut Cbor<'_>) -> Result<T, ResidentErrorV1>,
) -> Result<T, ResidentErrorV1> {
    bounded(bytes.len()).and_then(|_| {
        let mut reader = Cbor::new(bytes);
        read(&mut reader).and_then(|value| reader.finish().map(|()| value))
    })
}

/// Reads the one member of a body.
fn read_only<'a, T>(
    reader: &mut Cbor<'a>,
    read: impl FnOnce(&mut Cbor<'a>) -> Result<T, ResidentErrorV1>,
) -> Result<T, ResidentErrorV1> {
    reader.fixed_array(1).and_then(|()| read(reader))
}

fn read_non_zero(reader: &mut Cbor<'_>) -> Result<NonZeroU64, ResidentErrorV1> {
    reader
        .unsigned()
        .and_then(|number| NonZeroU64::new(number).ok_or(ResidentErrorV1::InvalidField))
}

fn write_noted(out: &mut Out, noted: &ResidentNotedFileV1) {
    out.array(2);
    out.byte_string(&noted.file_id);
    write_optional(out, noted.number.as_ref(), |out, number| {
        out.unsigned(number.get());
    });
}

fn read_noted(reader: &mut Cbor<'_>) -> Result<ResidentNotedFileV1, ResidentErrorV1> {
    reader.fixed_array(2)?;
    Ok(ResidentNotedFileV1 {
        file_id: read_id(reader)?,
        number: read_optional(reader, read_non_zero)?,
    })
}

fn read_room(reader: &mut Cbor<'_>) -> Result<EntityId, ResidentErrorV1> {
    read_ulid(reader).map(EntityId::from_ulid)
}

fn read_time(reader: &mut Cbor<'_>) -> Result<WallTime, ResidentErrorV1> {
    reader.unsigned().map(WallTime::from_micros)
}

/// Refuses a deletion that the inference service's log can't hold: any but the
/// end of a retention with its keys, each once and in order.
fn retention_end(deletion: &ResidentDeletionV1) -> Result<(), ResidentErrorV1> {
    match deletion {
        ResidentDeletionV1::RetentionEnded { key_ids, .. } => {
            require(!key_ids.is_empty() && ascending(key_ids))
        }
        ResidentDeletionV1::PermissionEnded { .. } | ResidentDeletionV1::Erasure { .. } => {
            Err(ResidentErrorV1::InvalidField)
        }
    }
}
