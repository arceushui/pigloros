use ciborium::Value;
use pos_core::{ResidentHolderV1, WallTime};

use super::{
    all, bytes_of, hex, push, put, recovery_key, to_bytes, to_value, uint, Change, TestResult, T,
};
use crate::resident::key_file::ResidentReceiptNoteV1;
use crate::resident::restore_record::{ResidentRestoreRecordV1, MAX_RESIDENT_RESTORE_RECORD_BYTES};
use crate::resident::ResidentErrorV1;

const WITH_RECEIPT: &str = "
    8844524b523101005044444444444444444444444444444444051b00066517289880
    04582006b8ef218f6e2291a5fd5ec61ce1f7a83d3454f7d23eb04660f7443f792505
    7382051b0006651728988003";
const WITHOUT_RECEIPT: &str = "
    8844524b523101005044444444444444444444444444444444051b00066517289880
    04582006b8ef218f6e2291a5fd5ec61ce1f7a83d3454f7d23eb04660f7443f792505
    73f6";

fn record(
    receipt: Option<ResidentReceiptNoteV1>,
) -> Result<ResidentRestoreRecordV1, ResidentErrorV1> {
    Ok(ResidentRestoreRecordV1 {
        holder: ResidentHolderV1::Gateway,
        file_id: [0x44; 16],
        number: 5,
        time: WallTime::from_micros(T + 4),
        recovery_key_id: recovery_key()?.public_key().id(),
        receipt,
    })
}

const fn receipt(number: u64) -> ResidentReceiptNoteV1 {
    ResidentReceiptNoteV1 {
        number,
        time: WallTime::from_micros(T + 3),
    }
}

#[test]
fn records_match_the_published_vectors() -> TestResult {
    for (vector, receipt, length) in [
        (WITH_RECEIPT, Some(receipt(5)), 80),
        (WITHOUT_RECEIPT, None, 70),
    ] {
        let expected = record(receipt)?;
        let bytes = hex(vector);
        assert_eq!(bytes.len(), length);
        assert!(expected.to_bytes()? == bytes, "the record differs");
        assert_eq!(ResidentRestoreRecordV1::from_bytes(&bytes)?, expected);
    }
    Ok(())
}

#[test]
fn the_longest_record_is_read() -> TestResult {
    let longest = ResidentRestoreRecordV1 {
        holder: ResidentHolderV1::Inference,
        number: u64::MAX,
        time: WallTime::from_micros(u64::MAX),
        receipt: Some(ResidentReceiptNoteV1 {
            number: u64::MAX,
            time: WallTime::from_micros(u64::MAX),
        }),
        ..record(None)?
    };
    let bytes = longest.to_bytes()?;
    assert_eq!(bytes.len(), MAX_RESIDENT_RESTORE_RECORD_BYTES);
    assert_eq!(ResidentRestoreRecordV1::from_bytes(&bytes)?, longest);
    let mut longer = bytes;
    longer.push(0);
    assert_eq!(
        ResidentRestoreRecordV1::from_bytes(&longer),
        Err(ResidentErrorV1::BoundsExceeded)
    );
    Ok(())
}

#[test]
fn a_record_that_breaks_a_field_rule_isnt_written() -> TestResult {
    let good = record(Some(receipt(1)))?;
    assert!(good.to_bytes().is_ok());
    let broken = [
        ResidentRestoreRecordV1 {
            file_id: [0; 16],
            ..good
        },
        ResidentRestoreRecordV1 {
            number: 0,
            receipt: None,
            ..good
        },
        ResidentRestoreRecordV1 {
            receipt: Some(receipt(0)),
            ..good
        },
        ResidentRestoreRecordV1 {
            receipt: Some(receipt(6)),
            ..good
        },
    ];
    for record in broken {
        assert_eq!(
            record.to_bytes(),
            Err(ResidentErrorV1::InvalidField),
            "{record:?}"
        );
    }
    Ok(())
}

#[test]
fn every_other_form_is_refused() -> TestResult {
    let layout = ResidentErrorV1::InvalidEncoding;
    let field = ResidentErrorV1::InvalidField;
    let changes: Vec<(&str, Change, ResidentErrorV1)> = vec![
        ("magic", put(&[0], Value::Bytes(b"RKR2".to_vec())), layout),
        ("version", put(&[1], uint(2)), layout),
        ("holder", put(&[2], uint(2)), field),
        ("holder is no number", put(&[2], Value::Null), layout),
        ("file id of zeros", put(&[3], bytes_of(0, 16)), field),
        ("short file id", put(&[3], bytes_of(1, 15)), layout),
        (
            "number zero",
            all(vec![put(&[4], uint(0)), put(&[7], Value::Null)]),
            field,
        ),
        ("number is no number", put(&[4], Value::Bool(true)), layout),
        (
            "time below zero",
            put(&[5], Value::Integer((-1).into())),
            layout,
        ),
        ("short recovery key id", put(&[6], bytes_of(1, 31)), layout),
        ("receipt number zero", put(&[7, 0], uint(0)), field),
        ("receipt above the copy", put(&[7, 0], uint(6)), field),
        ("receipt is false", put(&[7], Value::Bool(false)), layout),
        ("receipt members", push(&[7], uint(0)), layout),
        ("receipt time", put(&[7, 1], Value::Null), layout),
        ("members", push(&[], uint(0)), layout),
    ];
    let vector = hex(WITH_RECEIPT);
    for (rule, change, error) in changes {
        let mut value = to_value(&vector)?;
        change(&mut value)?;
        let read = ResidentRestoreRecordV1::from_bytes(&to_bytes(&value)?);
        assert_eq!(read, Err(error), "{rule}");
    }
    for length in 0..vector.len() {
        let read = ResidentRestoreRecordV1::from_bytes(&vector[..length]);
        assert_eq!(read, Err(layout), "cut to {length}");
    }
    let trailing = [vector.as_slice(), &[0]].concat();
    let indefinite = [&[0x9f], &vector[1..], &[0xff]].concat();
    // The number 5 in two bytes rather than one.
    let longer_form = [&vector[..25], &[0x18], &vector[25..]].concat();
    for bytes in [trailing, indefinite, longer_form] {
        assert_eq!(ResidentRestoreRecordV1::from_bytes(&bytes), Err(layout));
    }
    Ok(())
}

#[test]
fn the_debug_form_names_no_id() -> TestResult {
    let form = format!("{:?}", record(Some(receipt(5)))?);
    assert!(form.contains("number: 5"));
    assert!(!form.contains("file_id") && !form.contains("recovery_key_id"));
    Ok(())
}
