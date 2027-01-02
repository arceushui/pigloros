//! Writing and reading of the arrays of a key file.

use pos_core::{
    EntityId, ErasureReferenceV1, EventId, Hash, ResidentEndCauseV1, ResidentErasureClassV1,
    TimelineId, WallTime,
};
use ulid::Ulid;

use super::{
    ResidentBackupV1, ResidentCopyNoteV1, ResidentDeletionV1, ResidentFirstHeldV1,
    ResidentHostPartV1, ResidentKeyEntryV1, ResidentLogEntryV1, ResidentReceiptNoteV1,
    ResidentSharedPartV1,
};
use crate::resident::keys::{ResidentKeyV1, ResidentRecoveryPublicKeyV1, ResidentSigningSeedV1};
use crate::resident::{
    encoded, holder_of, read_id, read_list, read_magic, role_of, Cbor, Out, ResidentErrorV1,
};

const SHARED_MAGIC: [u8; 4] = *b"RKS1";
const PERMISSION_ENDED: u64 = 1;
const RETENTION_ENDED: u64 = 2;
const ERASURE: u64 = 3;
/// The members of an entry of each kind, from the kind on.
const PERMISSION_MEMBERS: usize = 7;
const RETENTION_MEMBERS: usize = 3;
const ERASURE_MEMBERS: usize = 6;

pub(super) fn write_shared(out: &mut Out, shared: &ResidentSharedPartV1) {
    out.magic(9, SHARED_MAGIC);
    out.unsigned(u64::from(shared.holder.code()));
    out.byte_string(&shared.file_id);
    out.unsigned(shared.number);
    write_keys(out, &shared.keys);
    write_log(out, &shared.log);
    out.unsigned(shared.dropped_through);
    write_optional(out, shared.check_code.as_ref(), |out, code| {
        out.byte_string(code);
    });
}

/// Writes a log in its order, whatever order it is given in.
pub(in crate::resident) fn write_log(out: &mut Out, log: &[ResidentLogEntryV1]) {
    out.array(log.len());
    if out.bytes.is_none() {
        // The order doesn't change the length.
        for entry in log {
            write_entry(out, entry);
        }
    } else {
        let mut sorted: Vec<(u64, Vec<u8>)> = log.iter().map(log_order).collect();
        sorted.sort_unstable();
        for (_, entry) in &sorted {
            out.raw(entry);
        }
    }
}

pub(super) fn read_shared(reader: &mut Cbor<'_>) -> Result<ResidentSharedPartV1, ResidentErrorV1> {
    read_magic(reader, 9, SHARED_MAGIC)?;
    Ok(ResidentSharedPartV1 {
        holder: holder_of(reader.unsigned()?)?,
        file_id: read_id(reader)?,
        number: reader.unsigned()?,
        keys: read_keys(reader)?,
        log: read_list(reader, usize::MAX, read_entry)?,
        dropped_through: reader.unsigned()?,
        check_code: reader.optional_bytes()?,
    })
}

/// The position of an entry in the log: by number, then by its bytes.
pub(super) fn log_order(entry: &ResidentLogEntryV1) -> (u64, Vec<u8>) {
    (
        entry.number,
        encoded(|out| write_entry(out, entry)).to_vec(),
    )
}

pub(super) fn write_host(out: &mut Out, host: &ResidentHostPartV1) {
    out.array(10);
    write_keys(out, &host.kept_out_keys);
    write_ids(out, &host.handed_out);
    write_optional(out, host.confirmed_copy.as_ref(), write_copy_note);
    let mut begun = host.begun_copies.clone();
    begun.sort_unstable_by_key(|note| (note.number, note.digest));
    out.array(begun.len());
    for note in &begun {
        write_copy_note(out, note);
    }
    write_ids(out, &host.held_keys);
    let mut first_held = host.first_held.clone();
    first_held.sort_unstable_by_key(|note| note.number);
    out.array(first_held.len());
    for note in &first_held {
        write_pair(out, note.number, note.time);
    }
    out.boolean(host.check_code_entered);
    write_optional(out, host.receipt.as_ref(), |out, receipt| {
        write_pair(out, receipt.number, receipt.time);
    });
    out.boolean(host.just_restored);
    write_optional(out, host.backup.as_ref(), |out, backup| {
        out.array(2);
        out.byte_string(backup.signing_seed.bytes());
        out.byte_string(&backup.recovery_public_key.to_bytes());
    });
}

pub(super) fn read_host(reader: &mut Cbor<'_>) -> Result<ResidentHostPartV1, ResidentErrorV1> {
    reader.fixed_array(10)?;
    Ok(ResidentHostPartV1 {
        kept_out_keys: read_keys(reader)?,
        handed_out: read_ids(reader)?,
        confirmed_copy: read_optional(reader, read_copy_note)?,
        begun_copies: read_list(reader, usize::MAX, read_copy_note)?,
        held_keys: read_ids(reader)?,
        first_held: read_list(reader, usize::MAX, |reader| {
            read_pair(reader).map(|(number, time)| ResidentFirstHeldV1 { number, time })
        })?,
        check_code_entered: reader.boolean()?,
        receipt: read_optional(reader, |reader| {
            read_pair(reader).map(|(number, time)| ResidentReceiptNoteV1 { number, time })
        })?,
        just_restored: reader.boolean()?,
        backup: read_optional(reader, read_backup)?,
    })
}

fn read_backup(reader: &mut Cbor<'_>) -> Result<ResidentBackupV1, ResidentErrorV1> {
    reader.fixed_array(2)?;
    Ok(ResidentBackupV1 {
        signing_seed: ResidentSigningSeedV1::from_bytes(reader.bytes()?),
        recovery_public_key: ResidentRecoveryPublicKeyV1::from_bytes(reader.bytes()?)?,
    })
}

pub(in crate::resident) fn write_optional<T>(
    out: &mut Out,
    value: Option<&T>,
    write: impl FnOnce(&mut Out, &T),
) {
    match value {
        Some(value) => write(out, value),
        None => out.null(),
    }
}

pub(in crate::resident) fn read_optional<'a, T>(
    reader: &mut Cbor<'a>,
    read: impl FnOnce(&mut Cbor<'a>) -> Result<T, ResidentErrorV1>,
) -> Result<Option<T>, ResidentErrorV1> {
    if reader.null() {
        Ok(None)
    } else {
        read(reader).map(Some)
    }
}

fn write_keys(out: &mut Out, keys: &[ResidentKeyEntryV1]) {
    let mut sorted: Vec<&ResidentKeyEntryV1> = keys.iter().collect();
    sorted.sort_by_key(|entry| entry.key.id());
    out.array(sorted.len());
    for entry in sorted {
        out.array(3);
        out.byte_string(&entry.key.id());
        out.unsigned(u64::from(entry.role.code()));
        out.byte_string(entry.key.material());
    }
}

fn read_keys(reader: &mut Cbor<'_>) -> Result<Vec<ResidentKeyEntryV1>, ResidentErrorV1> {
    read_list(reader, usize::MAX, |reader| {
        reader.fixed_array(3)?;
        let id = reader.bytes()?;
        let role = role_of(reader.unsigned()?)?;
        ResidentKeyV1::new(id, reader.bytes()?).map(|key| ResidentKeyEntryV1 { role, key })
    })
}

/// Writes key ids in ascending order, whatever order they are given in.
pub(in crate::resident) fn write_ids(out: &mut Out, ids: &[[u8; 16]]) {
    out.array(ids.len());
    if out.bytes.is_none() {
        // Each id takes a head of one byte and its own 16.
        out.length += 17 * ids.len();
    } else {
        write_sorted_ids(out, ids);
    }
}

fn write_sorted_ids(out: &mut Out, ids: &[[u8; 16]]) {
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    for id in &sorted {
        out.byte_string(id);
    }
}

/// Reads key ids in the order that they have; the caller checks it.
pub(in crate::resident) fn read_ids(
    reader: &mut Cbor<'_>,
) -> Result<Vec<[u8; 16]>, ResidentErrorV1> {
    read_list(reader, usize::MAX, read_id)
}

fn write_copy_note(out: &mut Out, note: &ResidentCopyNoteV1) {
    out.array(2);
    out.unsigned(note.number);
    out.byte_string(&note.digest);
}

fn read_copy_note(reader: &mut Cbor<'_>) -> Result<ResidentCopyNoteV1, ResidentErrorV1> {
    reader.fixed_array(2)?;
    Ok(ResidentCopyNoteV1 {
        number: reader.unsigned()?,
        digest: reader.bytes()?,
    })
}

pub(in crate::resident) fn write_pair(out: &mut Out, number: u64, time: WallTime) {
    out.array(2);
    out.unsigned(number);
    out.unsigned(time.as_micros());
}

pub(in crate::resident) fn read_pair(
    reader: &mut Cbor<'_>,
) -> Result<(u64, WallTime), ResidentErrorV1> {
    reader.fixed_array(2)?;
    let number = reader.unsigned()?;
    reader
        .unsigned()
        .map(|time| (number, WallTime::from_micros(time)))
}

fn write_entry(out: &mut Out, entry: &ResidentLogEntryV1) {
    write_members(
        out,
        &[entry.number, entry.time.as_micros()],
        &entry.deletion,
    );
}

/// An entry without its number.
pub(in crate::resident) fn write_unnumbered_entry(
    out: &mut Out,
    time: WallTime,
    deletion: &ResidentDeletionV1,
) {
    write_members(out, &[time.as_micros()], deletion);
}

/// An entry without its number and time.
pub(in crate::resident) fn write_deletion(out: &mut Out, deletion: &ResidentDeletionV1) {
    write_members(out, &[], deletion);
}

/// An entry of which only `prefix` stands before its kind.
fn write_members(out: &mut Out, prefix: &[u64], deletion: &ResidentDeletionV1) {
    let head = |out: &mut Out, members: usize, kind| {
        out.array(prefix.len() + members);
        for value in prefix {
            out.unsigned(*value);
        }
        out.unsigned(kind);
    };
    match deletion {
        ResidentDeletionV1::PermissionEnded {
            room,
            person,
            key_id,
            grant_timeline,
            grant_event,
            grant_digest,
            cause,
        } => {
            head(out, PERMISSION_MEMBERS, PERMISSION_ENDED);
            out.byte_string(&room.inner().to_bytes());
            out.byte_string(&person.inner().to_bytes());
            write_optional(out, key_id.as_ref(), |out, id| out.byte_string(id));
            out.array(2);
            out.byte_string(&grant_timeline.inner().to_bytes());
            out.byte_string(&grant_event.inner().to_bytes());
            out.byte_string(grant_digest.as_bytes());
            out.unsigned(u64::from(cause.code()));
        }
        ResidentDeletionV1::RetentionEnded { room, key_ids } => {
            head(out, RETENTION_MEMBERS, RETENTION_ENDED);
            out.byte_string(&room.inner().to_bytes());
            write_ids(out, key_ids);
        }
        ResidentDeletionV1::Erasure {
            person,
            key_ids,
            erasure_id,
            request_digest,
            class,
        } => {
            head(out, ERASURE_MEMBERS, ERASURE);
            out.byte_string(&person.inner().to_bytes());
            write_ids(out, key_ids);
            out.byte_string(&erasure_id.to_bytes());
            out.byte_string(&request_digest.digest());
            out.unsigned(u64::from(class.code()));
        }
    }
}

pub(in crate::resident) fn read_entry(
    reader: &mut Cbor<'_>,
) -> Result<ResidentLogEntryV1, ResidentErrorV1> {
    read_members::<2>(reader).map(|([number, time], deletion)| ResidentLogEntryV1 {
        number,
        time: WallTime::from_micros(time),
        deletion,
    })
}

/// An entry without its number.
pub(in crate::resident) fn read_unnumbered_entry(
    reader: &mut Cbor<'_>,
) -> Result<(ResidentDeletionV1, WallTime), ResidentErrorV1> {
    read_members::<1>(reader).map(|([time], deletion)| (deletion, WallTime::from_micros(time)))
}

/// An entry without its number and time.
pub(in crate::resident) fn read_deletion(
    reader: &mut Cbor<'_>,
) -> Result<ResidentDeletionV1, ResidentErrorV1> {
    read_members::<0>(reader).map(|(_, deletion)| deletion)
}

/// An entry with `N` numbers before its kind.
fn read_members<const N: usize>(
    reader: &mut Cbor<'_>,
) -> Result<([u64; N], ResidentDeletionV1), ResidentErrorV1> {
    let members = reader.array(N + PERMISSION_MEMBERS)?;
    let mut prefix = [0; N];
    for value in &mut prefix {
        *value = reader.unsigned()?;
    }
    let deletion = match (reader.unsigned()?, members.checked_sub(N)) {
        (PERMISSION_ENDED, Some(PERMISSION_MEMBERS)) => read_permission_ended(reader),
        (RETENTION_ENDED, Some(RETENTION_MEMBERS)) => read_retention_ended(reader),
        (ERASURE, Some(ERASURE_MEMBERS)) => read_erasure(reader),
        _ => Err(ResidentErrorV1::InvalidEncoding),
    }?;
    Ok((prefix, deletion))
}

pub(in crate::resident) fn read_ulid(reader: &mut Cbor<'_>) -> Result<Ulid, ResidentErrorV1> {
    read_id(reader).map(Ulid::from_bytes)
}

fn read_permission_ended(reader: &mut Cbor<'_>) -> Result<ResidentDeletionV1, ResidentErrorV1> {
    let room = EntityId::from_ulid(read_ulid(reader)?);
    let person = EntityId::from_ulid(read_ulid(reader)?);
    let key_id = read_optional(reader, read_id)?;
    reader.fixed_array(2)?;
    let grant_timeline = TimelineId::from_ulid(read_ulid(reader)?);
    let grant_event = EventId::from_ulid(read_ulid(reader)?);
    let grant_digest = Hash::from_bytes(reader.bytes()?);
    let cause =
        ResidentEndCauseV1::from_code(reader.unsigned()?).ok_or(ResidentErrorV1::InvalidField)?;
    Ok(ResidentDeletionV1::PermissionEnded {
        room,
        person,
        key_id,
        grant_timeline,
        grant_event,
        grant_digest,
        cause,
    })
}

fn read_retention_ended(reader: &mut Cbor<'_>) -> Result<ResidentDeletionV1, ResidentErrorV1> {
    let room = EntityId::from_ulid(read_ulid(reader)?);
    read_ids(reader).map(|key_ids| ResidentDeletionV1::RetentionEnded { room, key_ids })
}

fn read_erasure(reader: &mut Cbor<'_>) -> Result<ResidentDeletionV1, ResidentErrorV1> {
    let person = EntityId::from_ulid(read_ulid(reader)?);
    let key_ids = read_ids(reader)?;
    let erasure_id = read_ulid(reader)?;
    let request_digest = ErasureReferenceV1::from_digest(reader.bytes()?);
    let class = ResidentErasureClassV1::from_code(reader.unsigned()?)
        .ok_or(ResidentErrorV1::InvalidField)?;
    Ok(ResidentDeletionV1::Erasure {
        person,
        key_ids,
        erasure_id,
        request_digest,
        class,
    })
}
