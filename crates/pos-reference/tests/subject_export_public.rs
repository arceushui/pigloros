//! The offline Subject Export check through its public function and binary.
//!
//! `vectors/subject_export/saved_export.json` comes from the independent
//! Python encoder beside it: one volume that passes, one variant for each rule
//! of a volume and the volumes of each series rule.

use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::Command;

use ciborium::value::Value;
use ed25519_dalek::{Signer, SigningKey};
use pos_reference::subject_export::{
    verify_saved_subject_export, verify_saved_subject_export_series,
    SubjectExportCheckError as Failure, SubjectExportRecord, SubjectExportReport,
    SubjectExportResult, SubjectExportSeriesGap, SubjectExportSeriesVerdict, TrustedExportKey,
};
use tempfile::TempDir;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const CORPUS: &str = include_str!("vectors/subject_export/saved_export.json");
const GATEWAY_CORPUS: &str =
    include_str!("../../pos-runtime/src/subject_export/export_v2_vectors.json");
const ROOT: [u8; 16] = [0x21; 16];
const FORK: [u8; 16] = [0x22; 16];
/// The position of the `EXP1` row, and its member index.
const RECORDS_ROW: usize = 6;
const RECORDS_MEMBER: usize = 7;

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

fn unhex(text: &str) -> TestResult<Vec<u8>> {
    (0..text.len())
        .step_by(2)
        .map(|at| Ok(u8::from_str_radix(&text[at..at + 2], 16)?))
        .collect()
}

fn digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(&[domain, bytes].concat()).as_bytes()
}

fn encode(value: &Value) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)?;
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> TestResult<Value> {
    Ok(ciborium::from_reader(bytes)?)
}

fn items(value: &mut Value) -> TestResult<&mut Vec<Value>> {
    value.as_array_mut().ok_or_else(|| "not an array".into())
}

fn uint(value: u64) -> Value {
    Value::Integer(value.into())
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

/// A saved export held in memory until it is written.
struct Saved {
    signature: serde_json::Value,
    members: Vec<Option<Vec<u8>>>,
}

impl Saved {
    fn load() -> TestResult<Self> {
        let corpus: serde_json::Value = serde_json::from_str(CORPUS)?;
        let members = corpus["members"]
            .as_array()
            .ok_or("members")?
            .iter()
            .map(|member| member.as_str().map(unhex).transpose())
            .collect::<TestResult<_>>()?;
        Ok(Self {
            signature: corpus["signature"].clone(),
            members,
        })
    }

    fn member(&self, index: usize) -> TestResult<Vec<u8>> {
        self.members[index].clone().ok_or_else(|| "no bytes".into())
    }

    /// Sign member 0 as it is now.
    fn sign(&mut self) -> TestResult {
        let manifest = digest(b"PiglorOS.GatewayExportManifest.v3\0", &self.member(0)?);
        let message = [
            &b"pigloros/role-signature/v1"[..],
            &14_u32.to_be_bytes(),
            b"piglor-gateway",
            &[11],
            &1_u64.to_be_bytes(),
            b"PiglorOS.GatewayExportManifestSignature.v1\0",
            &manifest,
        ]
        .concat();
        self.signature["signature"] = hex(&signing_key().sign(&message).to_bytes()).into();
        Ok(())
    }

    /// Change the manifest and sign it again.
    fn edit_manifest(
        &mut self,
        edit: impl FnOnce(&mut Vec<Value>) -> TestResult,
    ) -> TestResult<&mut Self> {
        let mut manifest = decode(&self.member(0)?)?;
        edit(items(&mut manifest)?)?;
        self.members[0] = Some(encode(&manifest)?);
        self.sign()?;
        Ok(self)
    }

    /// Change one field of one manifest row.
    fn edit_row(&mut self, row: usize, field: usize, value: Value) -> TestResult<&mut Self> {
        self.edit_manifest(|manifest| {
            items(&mut items(&mut manifest[13])?[row])?[field] = value;
            Ok(())
        })
    }

    /// Replace a member's bytes and list them in the signed manifest.
    fn relist(&mut self, index: usize, bytes: Vec<u8>) -> TestResult<&mut Self> {
        let listed = digest(b"PiglorOS.GatewayExportMember.v1\0", &bytes);
        let size = u64::try_from(bytes.len())?;
        self.members[index] = Some(bytes);
        self.edit_row(index - 1, 6, Value::Bytes(listed.to_vec()))?
            .edit_row(index - 1, 7, uint(size))
    }

    /// Change the `EXP1` member and list it again.
    fn edit_records(
        &mut self,
        edit: impl FnOnce(&mut Vec<Value>) -> TestResult,
    ) -> TestResult<&mut Self> {
        let mut records = decode(&self.member(RECORDS_MEMBER)?)?;
        edit(items(&mut records)?)?;
        self.relist(RECORDS_MEMBER, encode(&records)?)
    }

    fn write(&self) -> TestResult<TempDir> {
        let directory = TempDir::new()?;
        let members = directory.path().join("members");
        fs::create_dir(&members)?;
        fs::write(
            directory.path().join("signature.json"),
            serde_json::to_vec(&self.signature)?,
        )?;
        for (index, member) in self.members.iter().enumerate() {
            if let Some(bytes) = member {
                fs::write(members.join(format!("{index}.cbor")), bytes)?;
            }
        }
        Ok(directory)
    }

    fn check(&self) -> TestResult<Result<SubjectExportReport, Failure>> {
        Ok(verify_saved_subject_export(
            self.write()?.path(),
            &trusted()?,
        ))
    }
}

fn key_line() -> TestResult<String> {
    let corpus: serde_json::Value = serde_json::from_str(CORPUS)?;
    Ok(corpus["trusted_key"].as_str().ok_or("key")?.to_owned())
}

fn trusted() -> TestResult<TrustedExportKey> {
    TrustedExportKey::parse(&key_line()?).ok_or_else(|| "key line".into())
}

fn report(records: bool, not_saved: &[u64]) -> SubjectExportReport {
    let records = if records {
        vec![
            SubjectExportRecord {
                timeline_id: ROOT,
                result: SubjectExportResult::NotRecomputed,
            },
            SubjectExportRecord {
                timeline_id: FORK,
                result: SubjectExportResult::OnlyGatewayCanCheck,
            },
        ]
    } else {
        Vec::new()
    };
    SubjectExportReport {
        volume: 1,
        whole: true,
        replay_claim: 3,
        without_bytes: vec![3],
        not_saved: not_saved.to_vec(),
        records,
    }
}

const SUMMARY: &str = "signature: verified
volume: 1, the whole series
results not re-computed
replay claim: unverifiable-artifacts-missing
members without bytes: [3]
members not saved: []
timeline 21212121212121212121212121212121: signed; results not re-computed
timeline 22222222222222222222222222222222: signed, but the result can only be checked by the Gateway that made it
all members with bytes checked";

#[test]
fn a_saved_export_of_the_independent_encoder_passes() -> TestResult {
    let passed = Saved::load()?.check()??;
    assert_eq!(passed, report(true, &[]));
    assert!(passed.is_complete());
    assert_eq!(passed.summary(), SUMMARY);
    Ok(())
}

/// The bytes the encoder stores at `index`.
fn case_blob(corpus: &serde_json::Value, index: &serde_json::Value) -> TestResult<Vec<u8>> {
    let index = usize::try_from(index.as_u64().ok_or("index")?)?;
    unhex(corpus["blobs"][index].as_str().ok_or("blob")?)
}

/// The export of one case of the encoder.
fn case_export(corpus: &serde_json::Value, case: &serde_json::Value) -> TestResult<TempDir> {
    let members = case["members"]
        .as_array()
        .ok_or("members")?
        .iter()
        .map(|index| {
            (!index.is_null())
                .then(|| case_blob(corpus, index))
                .transpose()
        })
        .collect::<TestResult<_>>()?;
    let saved = Saved {
        signature: case["signature"].clone(),
        members,
    };
    let directory = saved.write()?;
    if let Some(text) = case["signature_text"].as_str() {
        fs::write(directory.path().join("signature.json"), text)?;
    }
    Ok(directory)
}

/// What the report says of each record, as the encoder writes it.
fn results(report: &SubjectExportReport) -> Vec<serde_json::Value> {
    report
        .records
        .iter()
        .map(|record| format!("{:?}", record.result).into())
        .collect()
}

#[test]
fn every_case_of_the_encoder_has_its_outcome() -> TestResult {
    let corpus: serde_json::Value = serde_json::from_str(CORPUS)?;
    for case in corpus["cases"].as_array().ok_or("cases")? {
        let line = case["trusted_key"].as_str().map(str::to_owned);
        let line = line.map_or_else(key_line, Ok)?;
        let key = TrustedExportKey::parse(&line).ok_or("key line")?;
        let directory = case_export(&corpus, case)?;
        let checked = verify_saved_subject_export(directory.path(), &key);
        if let (Ok(report), Some(expected)) = (&checked, case["results"].as_array()) {
            assert_eq!(results(report), *expected, "{}", case["name"]);
        }
        let outcome = checked.err().map(|error| format!("{error:?}"));
        assert_eq!(
            outcome.as_deref(),
            case["error"].as_str(),
            "{}",
            case["name"]
        );
    }
    Ok(())
}

#[test]
fn a_parent_that_is_not_saved_or_has_no_bytes_is_named() -> TestResult {
    let corpus: serde_json::Value = serde_json::from_str(CORPUS)?;
    for name in ["plain: parent not saved", "plain: parent without bytes"] {
        let case = corpus["cases"]
            .as_array()
            .ok_or("cases")?
            .iter()
            .find(|case| case["name"] == name)
            .ok_or("case")?;
        let directory = case_export(&corpus, case)?;
        let passed = verify_saved_subject_export(directory.path(), &trusted()?)?;
        assert_eq!(
            passed.records[1].result,
            SubjectExportResult::AncestorsNotChecked,
            "{name}"
        );
        assert!(passed.summary().contains("; ancestors not checked\n"));
    }
    Ok(())
}

#[test]
fn the_report_names_an_unknown_claim() {
    let mut unknown = report(false, &[]);
    unknown.replay_claim = 9;
    assert!(unknown.summary().contains("\nreplay claim: unknown\n"));
}

#[cfg(unix)]
#[test]
fn a_members_directory_that_cannot_be_listed_fails() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let directory = Saved::load()?.write()?;
    let members = directory.path().join("members");
    fs::set_permissions(&members, fs::Permissions::from_mode(0o300))?;
    // Root lists it all the same, so the condition does not arise there.
    let unlistable = fs::read_dir(&members).is_err();
    let outcome = verify_saved_subject_export(directory.path(), &trusted()?);
    fs::set_permissions(&members, fs::Permissions::from_mode(0o700))?;
    assert!(!unlistable || outcome == Err(Failure::UnexpectedFile));
    Ok(())
}

#[test]
fn a_member_that_was_not_saved_leaves_the_export_incomplete() -> TestResult {
    let mut saved = Saved::load()?;
    saved.members[1] = None;
    let partial = saved.check()??;
    // Without the root's member its ancestors are unknown.
    let mut expected = report(true, &[1]);
    expected.records[0].result = SubjectExportResult::AncestorsNotChecked;
    assert_eq!(partial, expected);
    assert!(!partial.is_complete());
    assert!(partial.summary().ends_with("\nnot completely checked"));

    saved.members[RECORDS_MEMBER] = None;
    assert_eq!(saved.check()??, report(false, &[1, 7]));
    Ok(())
}

#[test]
fn only_the_trusted_export_key_line_is_read() -> TestResult {
    let line = key_line()?;
    let (identity, key) = line.split_once('=').ok_or("line")?;
    let accepted = format!("{identity}={}", key.to_uppercase());
    assert!(TrustedExportKey::parse(&accepted).is_some());
    let refused = [
        String::new(),
        format!("cGlnbG9yLWdhdGV3YXk/10/1={key}"),
        "cGlnbG9yLWdhdGV3YXk/11/1".to_owned(),
        format!("cGlnbG9yLWdhdGV3YXk/11/0={key}"),
        format!("cGlnbG9yLWdhdGV3YXk/11/01={key}"),
        format!("cGlnbG9yLWdhdGV3YXk/11/x={key}"),
        format!("{identity}={key}0"),
        format!("{identity}={key}00"),
        format!("{identity}={}g", &key[1..]),
        format!("{identity}=02{}", "00".repeat(31)),
    ];
    for line in refused {
        assert!(TrustedExportKey::parse(&line).is_none(), "{line}");
    }
    Ok(())
}

#[test]
fn an_export_without_a_usable_signature_fails() -> TestResult {
    let saved = Saved::load()?;
    let directory = saved.write()?;
    let file = directory.path().join("signature.json");
    let check =
        || -> TestResult<_> { Ok(verify_saved_subject_export(directory.path(), &trusted()?)) };

    let mut padded = fs::read(&file)?;
    padded.resize(4 * 1024, b' ');
    fs::write(&file, &padded)?;
    assert!(check()?.is_ok());
    padded.push(b' ');
    fs::write(&file, &padded)?;
    assert_eq!(check()?, Err(Failure::SignatureFile));
    fs::write(&file, b"{}")?;
    assert_eq!(check()?, Err(Failure::SignatureFile));
    fs::remove_file(&file)?;
    assert_eq!(check()?, Err(Failure::SignatureMissing));

    let not_a_directory = directory.path().join("members").join("0.cbor");
    assert_eq!(
        verify_saved_subject_export(&not_a_directory, &trusted()?),
        Err(Failure::SignatureFile)
    );
    Ok(())
}

#[test]
fn a_signature_of_another_key_identity_or_digest_fails() -> TestResult {
    let renamed = [
        ("algorithm", serde_json::json!("ed448")),
        ("owner", serde_json::json!("piglor-ledger")),
        ("role", serde_json::json!(10)),
        ("epoch", serde_json::json!(2)),
    ];
    for (field, value) in renamed {
        let mut saved = Saved::load()?;
        saved.signature[field] = value;
        assert_eq!(saved.check()?, Err(Failure::SignatureKey), "{field}");
    }
    let mut saved = Saved::load()?;
    saved.signature["signature"] = "00".into();
    assert_eq!(saved.check()?, Err(Failure::SignatureFile));
    saved.signature["signature"] = "00".repeat(64).into();
    assert_eq!(saved.check()?, Err(Failure::SignatureInvalid));

    let mut tampered = Saved::load()?;
    let mut manifest = tampered.member(0)?;
    manifest.push(0);
    tampered.members[0] = Some(manifest);
    assert_eq!(tampered.check()?, Err(Failure::SignatureInvalid));
    // Signed, the trailing byte still is not the deterministic encoding.
    tampered.sign()?;
    assert_eq!(tampered.check()?, Err(Failure::Manifest));

    // The key inside the file is not the one that is trusted.
    let other = SigningKey::from_bytes(&[8; 32]).verifying_key();
    let line = format!("cGlnbG9yLWdhdGV3YXk/11/1={}", hex(other.as_bytes()));
    let other = TrustedExportKey::parse(&line).ok_or("other key")?;
    assert_eq!(
        verify_saved_subject_export(Saved::load()?.write()?.path(), &other),
        Err(Failure::SignatureKey)
    );
    Ok(())
}

#[test]
fn an_inconsistent_manifest_fails() -> TestResult {
    let header = [
        (0, Value::Text("EXM2".into())),
        (1, uint(2)),
        (2, Value::Bytes(vec![0x51; 15])),
        (3, Value::Text("principal".into())),
        (12, uint(2)),
    ];
    for (field, value) in header {
        let mut saved = Saved::load()?;
        saved.edit_manifest(|manifest| {
            manifest[field] = value;
            Ok(())
        })?;
        assert_eq!(saved.check()?, Err(Failure::Manifest), "header {field}");
    }
    let digest = Value::Bytes(vec![1; 32]);
    let rows = [
        // another `ref`
        (0, 2, digest.clone()),
        // a state, claim, optionality or evaluator row no member has
        (0, 3, uint(1)),
        (0, 4, uint(1)),
        (0, 5, uint(1)),
        (3, 0, uint(1)),
        // bytes without a digest or a size
        (0, 6, Value::Null),
        (0, 7, Value::Null),
        // bytes on a frozen Timeline
        (2, 6, digest.clone()),
        (2, 7, uint(1)),
        // a record digest on a frozen Timeline or a revision
        (2, 9, digest.clone()),
        (3, 9, digest.clone()),
        // the `EXP1` row
        (RECORDS_ROW, 8, Value::Array(vec![uint(4); 5])),
        (RECORDS_ROW, 9, digest),
    ];
    for (row, field, value) in rows {
        let mut saved = Saved::load()?;
        saved.edit_row(row, field, value)?;
        assert_eq!(saved.check()?, Err(Failure::Manifest), "row {row} {field}");
    }
    // A revision whose ID is not one, listed under the `ref` of that key.
    let source_key = Value::Array(vec![uint(1), Value::Bytes(vec![1; 15]), uint(1)]);
    let reference = member_ref(2, &source_key)?;
    let mut saved = Saved::load()?;
    saved
        .edit_row(3, 1, source_key)?
        .edit_row(3, 2, reference)?;
    assert_eq!(saved.check()?, Err(Failure::Manifest), "revision ID");
    Ok(())
}

#[test]
fn the_replay_records_row_is_the_last_and_names_this_export() -> TestResult {
    let mut moved = Saved::load()?;
    moved.edit_manifest(|manifest| {
        items(&mut manifest[13])?.swap(RECORDS_ROW - 1, RECORDS_ROW);
        Ok(())
    })?;
    assert_eq!(moved.check()?, Err(Failure::Manifest));

    let mut foreign = Saved::load()?;
    foreign.edit_manifest(|manifest| {
        manifest[2] = Value::Bytes(vec![0x52; 16]);
        Ok(())
    })?;
    assert_eq!(foreign.check()?, Err(Failure::Manifest));

    // A record digest means nothing without the `EXP1` member.
    let mut unsealed = Saved::load()?;
    unsealed.members.pop();
    unsealed.edit_manifest(|manifest| {
        items(&mut manifest[13])?.pop();
        Ok(())
    })?;
    assert_eq!(unsealed.check()?, Err(Failure::Manifest));
    unsealed
        .edit_row(0, 9, Value::Null)?
        .edit_row(1, 9, Value::Null)?;
    assert_eq!(unsealed.check()??, report(false, &[]));
    Ok(())
}

/// The `ref` of the row of `class` whose source key is `source_key`.
fn member_ref(class: u64, source_key: &Value) -> TestResult<Value> {
    let listed = encode(&Value::Array(vec![uint(class), source_key.clone()]))?;
    let reference = digest(b"PiglorOS.GatewayExportMemberRef.v1\0", &listed);
    Ok(Value::Bytes(reference.to_vec()))
}

/// A frozen Timeline row, with the `ref` of its Timeline.
fn frozen_row(template: &Value, number: u128) -> TestResult<Value> {
    let source_key = Value::Array(vec![Value::Bytes(number.to_be_bytes().to_vec()), uint(1)]);
    let reference = member_ref(1, &source_key)?;
    let mut row = template.clone();
    let fields = items(&mut row)?;
    fields[1] = source_key;
    fields[2] = reference;
    Ok(row)
}

#[test]
fn a_manifest_holds_at_most_1022_data_rows() -> TestResult {
    for (count, passes) in [(0_u128, true), (1_022, true), (1_023, false)] {
        let mut saved = Saved::load()?;
        saved.members.truncate(1);
        saved.edit_manifest(|manifest| {
            let frozen = items(&mut manifest[13])?[2].clone();
            let rows = (0..count)
                .map(|number| frozen_row(&frozen, number))
                .collect::<TestResult<_>>()?;
            manifest[12] = uint(if count == 0 { 0 } else { 3 });
            manifest[13] = Value::Array(rows);
            Ok(())
        })?;
        assert_eq!(saved.check()?.is_ok(), passes, "{count}");
    }
    Ok(())
}

#[test]
fn a_member_that_differs_from_the_manifest_fails() -> TestResult {
    let mut changed = Saved::load()?;
    let mut bytes = changed.member(1)?;
    bytes[0] ^= 1;
    changed.members[1] = Some(bytes);
    assert_eq!(changed.check()?, Err(Failure::MemberMismatch(1)));

    let mut resized = Saved::load()?;
    resized.edit_row(0, 7, uint(1))?;
    assert_eq!(resized.check()?, Err(Failure::MemberMismatch(1)));

    let directory = Saved::load()?.write()?;
    let member = directory.path().join("members").join("2.cbor");
    fs::remove_file(&member)?;
    fs::create_dir(&member)?;
    assert_eq!(
        verify_saved_subject_export(directory.path(), &trusted()?),
        Err(Failure::MemberUnreadable(2))
    );
    Ok(())
}

/// A part that is no canonical array, or has a row without a tag and a local
/// sequence, is refused.
#[test]
fn a_part_that_cannot_be_read_fails() -> TestResult {
    let part = Saved::load()?.member(1)?;
    let with_row = |row: Vec<Value>| -> TestResult<Vec<u8>> {
        let mut value = decode(&part)?;
        items(&mut value)?[8] = Value::Array(vec![Value::Array(row)]);
        encode(&value)
    };
    let bodies = [
        ("not canonical", [part.as_slice(), &[0]].concat()),
        ("not an array", encode(&uint(0))?),
        ("tag", with_row(vec![Value::Text("kept".into())])?),
        (
            "local sequence",
            with_row(vec![uint(1), Value::Text("one".into())])?,
        ),
    ];
    for (name, bytes) in bodies {
        let mut saved = Saved::load()?;
        saved.relist(1, bytes)?;
        assert_eq!(saved.check()?, Err(Failure::TimelinePart(1)), "{name}");
    }
    Ok(())
}

/// A later volume whose one part starts at the last local sequence: no row
/// may follow it.
#[test]
fn a_part_whose_rows_pass_the_last_local_sequence_fails() -> TestResult {
    let mut saved = Saved::load()?;
    saved.members.truncate(2);
    let mut part = decode(&saved.member(1)?)?;
    let fields = items(&mut part)?;
    fields[6] = uint(u64::MAX);
    fields[7] = uint(u64::MAX);
    // A withheld row at that sequence.
    fields[8] = Value::Array(vec![Value::Array(vec![uint(1), uint(u64::MAX)])]);
    let bytes = encode(&part)?;
    let listed = digest(b"PiglorOS.GatewayExportMember.v1\0", &bytes);
    let size = u64::try_from(bytes.len())?;
    let id = Value::Bytes(ROOT.to_vec());
    let source_key = Value::Array(vec![id.clone(), uint(u64::MAX)]);
    let reference = member_ref(1, &source_key)?;
    saved.members[1] = Some(bytes);
    saved.edit_manifest(|manifest| {
        manifest[7] = Value::Bytes(vec![0x52; 16]);
        manifest[8] = uint(2);
        manifest[9] = Value::Bytes(vec![0x52; 16]);
        manifest[10] = Value::Array(vec![uint(1), id, uint(u64::MAX), uint(u64::MAX)]);
        let rows = items(&mut manifest[13])?;
        rows.truncate(1);
        let row = items(&mut rows[0])?;
        row[1] = source_key;
        row[2] = reference;
        row[6] = Value::Bytes(listed.to_vec());
        row[7] = uint(size);
        row[9] = Value::Null;
        let claim = row[4].clone();
        manifest[12] = claim;
        Ok(())
    })?;
    assert_eq!(saved.check()?, Err(Failure::TimelinePart(1)));
    Ok(())
}

#[test]
fn members_are_read_up_to_their_bounds() -> TestResult {
    // A revision is in no record, so only the manifest binds its bytes.
    let mut largest = Saved::load()?;
    largest.relist(4, vec![0; 8 * 1024 * 1024])?;
    assert_eq!(largest.check()??, report(true, &[]));
    largest.members[4] = Some(vec![0; 8 * 1024 * 1024 + 1]);
    assert_eq!(largest.check()?, Err(Failure::MemberUnreadable(4)));

    // No manifest can be as large as the bound, so only its read is checked.
    let mut manifest = Saved::load()?;
    manifest.members[0] = Some(vec![0; 256 * 1024]);
    assert_eq!(manifest.check()?, Err(Failure::SignatureInvalid));
    manifest.members[0] = Some(vec![0; 256 * 1024 + 1]);
    assert_eq!(manifest.check()?, Err(Failure::MemberUnreadable(0)));
    manifest.members[0] = None;
    assert_eq!(manifest.check()?, Err(Failure::MemberUnreadable(0)));
    Ok(())
}

#[test]
fn a_file_the_manifest_does_not_list_fails() -> TestResult {
    for name in ["3.cbor", "8.cbor", "01.cbor"] {
        let directory = Saved::load()?.write()?;
        fs::write(directory.path().join("members").join(name), b"x")?;
        assert_eq!(
            verify_saved_subject_export(directory.path(), &trusted()?),
            Err(Failure::UnexpectedFile),
            "{name}"
        );
    }
    Ok(())
}

/// The `EXP1` entry `at`, as its fields.
fn entry(records: &mut [Value], at: usize) -> TestResult<&mut Vec<Value>> {
    items(&mut items(&mut records[4])?[at])
}

#[test]
fn replay_records_that_differ_from_the_manifest_fail() -> TestResult {
    type Edit = fn(&mut Vec<Value>) -> TestResult;
    let edits: [(&str, Edit); 13] = [
        ("magic", |records| {
            records[0] = Value::Text("EXP2".into());
            Ok(())
        }),
        ("version", |records| {
            records[1] = uint(2);
            Ok(())
        }),
        ("export", |records| {
            records[2] = Value::Bytes(vec![0x52; 16]);
            Ok(())
        }),
        ("repeated", |records| {
            let entries = items(&mut records[4])?;
            entries[1] = entries[0].clone();
            Ok(())
        }),
        ("missing", |records| {
            items(&mut records[4])?.pop();
            Ok(())
        }),
        ("no shared inputs", |records| {
            records[3] = Value::Null;
            Ok(())
        }),
        ("empty profile", |records| {
            items(&mut records[3])?[0] = Value::Bytes(vec![0x80]);
            Ok(())
        }),
        ("licence", |records| {
            items(&mut records[3])?[3] = Value::Bytes(b"other".to_vec());
            Ok(())
        }),
        ("unknown Timeline", |records| {
            entry(records, 1)?[0] = Value::Bytes(vec![0x2f; 16]);
            Ok(())
        }),
        ("frozen Timeline", |records| {
            entry(records, 1)?[0] = Value::Bytes(vec![0x23; 16]);
            Ok(())
        }),
        ("event count", |records| {
            entry(records, 0)?[1] = uint(9);
            Ok(())
        }),
        ("record bytes", |records| {
            entry(records, 0)?[2] = Value::Bytes(b"record".to_vec());
            Ok(())
        }),
        ("disclosure", |records| {
            entry(records, 0)?[3] = uint(2);
            Ok(())
        }),
    ];
    for (name, edit) in edits {
        let mut saved = Saved::load()?;
        saved.edit_records(edit)?;
        assert_eq!(saved.check()?, Err(Failure::ReplayRecords), "{name}");
    }
    Ok(())
}

#[test]
fn a_listed_record_must_recompute() -> TestResult {
    // The manifest lists the changed record, so only its content is wrong.
    for (field, value) in [
        ("input_digest", Value::Array(vec![uint(1); 32])),
        ("artifact_closure_digest", Value::Array(vec![uint(1); 32])),
        ("input_digest", Value::Null),
    ] {
        let mut saved = Saved::load()?;
        let mut records = decode(&saved.member(RECORDS_MEMBER)?)?;
        let fields = entry(items(&mut records)?, 0)?;
        let mut record = decode(fields[2].as_bytes().ok_or("record")?)?;
        record
            .as_map_mut()
            .ok_or("map")?
            .iter_mut()
            .find(|(key, _)| key.as_text() == Some(field))
            .ok_or("field")?
            .1 = value;
        let bytes = encode(&record)?;
        let listed = digest(b"PiglorOS.ReproManifest.v1\0", &bytes);
        fields[2] = Value::Bytes(bytes);
        saved.relist(RECORDS_MEMBER, encode(&records)?)?.edit_row(
            0,
            9,
            Value::Bytes(listed.to_vec()),
        )?;
        assert_eq!(saved.check()?, Err(Failure::ReplayRecords), "{field}");
    }

    let mut noncanonical = Saved::load()?;
    let mut records = noncanonical.member(RECORDS_MEMBER)?;
    records.push(0);
    noncanonical.relist(RECORDS_MEMBER, records)?;
    assert_eq!(noncanonical.check()?, Err(Failure::ReplayRecords));
    Ok(())
}

#[test]
fn an_entry_needs_a_record_digest_on_its_own_row() -> TestResult {
    let mut saved = Saved::load()?;
    saved
        .edit_records(|records| {
            items(&mut records[4])?.remove(0);
            Ok(())
        })?
        .edit_row(1, 9, Value::Null)?;
    assert_eq!(saved.check()?, Err(Failure::ReplayRecords));

    // The row lists another record than the entry holds.
    let mut other = Saved::load()?;
    other.edit_row(0, 9, Value::Bytes(vec![1; 32]))?;
    assert_eq!(other.check()?, Err(Failure::ReplayRecords));
    Ok(())
}

#[test]
fn an_erased_seal_leaves_no_records() -> TestResult {
    let mut saved = Saved::load()?;
    saved
        .edit_records(|records| {
            records[3] = Value::Null;
            records[4] = Value::Array(Vec::new());
            Ok(())
        })?
        .edit_row(0, 9, Value::Null)?
        .edit_row(1, 9, Value::Null)?;
    assert_eq!(saved.check()??, report(false, &[]));
    Ok(())
}

/// The bytes of one record of the Gateway's frozen corpus.
fn gateway_record(name: &str) -> TestResult<Vec<u8>> {
    let corpus: serde_json::Value = serde_json::from_str(GATEWAY_CORPUS)?;
    let record = corpus["records"]
        .as_array()
        .ok_or("records")?
        .iter()
        .find(|record| record["name"] == name)
        .ok_or("record")?;
    unhex(record["bytes"].as_str().ok_or("bytes")?)
}

/// A saved export of the Gateway's frozen records, signed by the test key.
fn gateway_export(names: &[Option<&str>]) -> TestResult<Saved> {
    let mut saved = Saved::load()?;
    saved.members = names
        .iter()
        .map(|name| name.map(gateway_record).transpose())
        .collect::<TestResult<_>>()?;
    saved.sign()?;
    Ok(saved)
}

#[test]
fn the_gateway_frozen_manifests_and_members_match() -> TestResult {
    let members = gateway_export(&[
        Some("exm3-members"),
        Some("exe3-root"),
        Some("exe3-root-part2"),
        Some("exe3-fork"),
        None,
        Some("exr1-present"),
        None,
    ])?;
    let passed = members.check()??;
    assert_eq!(passed.without_bytes, [4]);
    assert_eq!(passed.not_saved, [6]);

    let mut sealed = gateway_export(&[
        Some("exm3-sealed-members"),
        Some("exe3-root"),
        Some("exe3-root-part2"),
        Some("exe3-fork"),
        None,
        Some("exr1-present"),
        Some("exr1-erased"),
        None,
    ])?;
    assert_eq!(sealed.check()??.not_saved, [7]);
    // The frozen `EXP1` holds placeholder records, not `ReproManifestV1`.
    sealed.members[7] = Some(gateway_record("exp1-records")?);
    assert_eq!(sealed.check()?, Err(Failure::ReplayRecords));

    let ensemble = gateway_export(&[
        Some("exm3-ensemble"),
        Some("exe3-root"),
        Some("exe3-root-part2"),
        Some("exr1-present"),
        Some("exc2-root"),
        None,
    ])?;
    assert_eq!(ensemble.check()??.not_saved, [5]);

    let second = gateway_export(&[
        Some("exm3-volume2"),
        Some("exe3-root-part2"),
        Some("exe3-fork"),
        None,
        Some("exr1-present"),
    ])?;
    let passed = second.check()??;
    assert_eq!((passed.volume, passed.whole), (2, false));
    assert_eq!(passed.not_saved, Vec::<u64>::new());

    assert!(gateway_export(&[Some("exm3-empty")])?.check()?.is_ok());
    Ok(())
}

/// The saved volumes of one series case of the encoder.
struct Series {
    directories: Vec<TempDir>,
    keys: Vec<String>,
}

impl Series {
    fn load(name: &str) -> TestResult<Self> {
        let corpus: serde_json::Value = serde_json::from_str(CORPUS)?;
        let case = corpus["series"]
            .as_array()
            .ok_or("series")?
            .iter()
            .find(|case| case["name"] == name)
            .ok_or("case")?;
        Self::of(&corpus, case)
    }

    fn of(corpus: &serde_json::Value, case: &serde_json::Value) -> TestResult<Self> {
        let directories = case["volumes"]
            .as_array()
            .ok_or("volumes")?
            .iter()
            .map(|volume| case_export(corpus, volume))
            .collect::<TestResult<_>>()?;
        let keys = case["keys"]
            .as_array()
            .ok_or("keys")?
            .iter()
            .map(|key| key.as_str().map(str::to_owned).ok_or_else(|| "key".into()))
            .collect::<TestResult<_>>()?;
        Ok(Self { directories, keys })
    }

    fn trusted(&self) -> TestResult<Vec<TrustedExportKey>> {
        self.keys
            .iter()
            .map(|line| TrustedExportKey::parse(line).ok_or_else(|| "key line".into()))
            .collect()
    }

    fn paths(&self) -> Vec<&Path> {
        self.directories.iter().map(TempDir::path).collect()
    }

    /// The command's arguments for this series.
    fn arguments(&self) -> Vec<&OsStr> {
        let mut arguments = vec![OsStr::new("--series")];
        arguments.extend(self.paths().into_iter().map(Path::as_os_str));
        arguments.push("--trusted".as_ref());
        arguments.extend(self.keys.iter().map(OsStr::new));
        arguments
    }
}

#[test]
fn every_series_of_the_encoder_has_its_outcome() -> TestResult {
    let corpus: serde_json::Value = serde_json::from_str(CORPUS)?;
    for case in corpus["series"].as_array().ok_or("series")? {
        let name = &case["name"];
        let series = Series::of(&corpus, case)?;
        match verify_saved_subject_export_series(&series.paths(), &series.trusted()?) {
            Ok(report) => {
                let verdict = format!("{:?}", report.verdict());
                let gap = report.gap.map(|gap| format!("{gap:?}"));
                assert_eq!(Some(verdict.as_str()), case["verdict"].as_str(), "{name}");
                assert_eq!(gap.as_deref(), case["gap"].as_str(), "{name}");
                assert_eq!(None, case["error"].as_str(), "{name}");
                if let Some(expected) = case["results"].as_array() {
                    let found: Vec<serde_json::Value> = report
                        .volumes
                        .iter()
                        .map(|volume| results(volume).into())
                        .collect();
                    assert_eq!(found, *expected, "{name}");
                }
            }
            Err(failed) => {
                let found = format!("volume directory {}: {:?}", failed.directory, failed.error);
                assert_eq!(Some(found.as_str()), case["error"].as_str(), "{name}");
            }
        }
    }
    Ok(())
}

#[test]
fn no_volume_at_all_is_not_a_complete_series() -> TestResult {
    let report = verify_saved_subject_export_series(&[], &[trusted()?])?;
    assert_eq!(report.gap, Some(SubjectExportSeriesGap::Volume(1)));
    assert_eq!(report.verdict(), SubjectExportSeriesVerdict::NotComplete);
    assert_eq!(
        report.summary(),
        "volume 1 is missing\nseries: not complete"
    );
    Ok(())
}

/// The lines of an empty or bodiless volume of a series.
fn volume_lines(volume: u64, without_bytes: &str) -> String {
    format!(
        "signature: verified
volume: {volume}, of a series
results not re-computed
replay claim: unverifiable-artifacts-missing
members without bytes: {without_bytes}
members not saved: []
all members with bytes checked"
    )
}

#[test]
fn a_series_lists_its_members_without_bytes() -> TestResult {
    let series = Series::load("a split Timeline frozen")?;
    let report = verify_saved_subject_export_series(&series.paths(), &series.trusted()?)?;
    let expected = format!(
        "{}\n{}\nseries: complete, with members without bytes: \
         volume 1 member 1, volume 2 member 1, volume 2 member 2",
        volume_lines(1, "[1]"),
        volume_lines(2, "[1, 2]")
    );
    assert_eq!(report.summary(), expected);
    Ok(())
}

#[test]
fn a_series_names_why_it_is_not_complete() -> TestResult {
    for (name, gap) in [
        ("the last volume missing", "volume 2 is missing"),
        (
            "link: another series",
            "volume 2 does not link to the series: SeriesId",
        ),
        (
            "a cut Timeline not carried on",
            "the parts of a Timeline do not carry on into volume 2",
        ),
    ] {
        let series = Series::load(name)?;
        let report = verify_saved_subject_export_series(&series.paths(), &series.trusted()?)?;
        let ending = format!("\n{gap}\nseries: not complete");
        assert!(report.summary().ends_with(&ending), "{name}");
    }
    Ok(())
}

#[test]
fn a_trusted_key_states_its_epoch() -> TestResult {
    assert_eq!(trusted()?.epoch(), 1);
    Ok(())
}

fn run(arguments: &[&OsStr]) -> TestResult<(Option<i32>, String)> {
    let output = Command::new(env!("CARGO_BIN_EXE_pos-subject-export-verifier"))
        .args(arguments)
        .output()?;
    Ok((output.status.code(), String::from_utf8(output.stdout)?))
}

#[test]
fn the_command_reports_by_text_and_exit_code() -> TestResult {
    let line = key_line()?;
    let mut saved = Saved::load()?;
    let complete = saved.write()?;
    assert_eq!(
        run(&[complete.path().as_os_str(), line.as_ref()])?,
        (Some(0), format!("{SUMMARY}\n"))
    );

    saved.members[1] = None;
    let partial = saved.write()?;
    let (code, text) = run(&[partial.path().as_os_str(), line.as_ref()])?;
    assert_eq!(code, Some(3));
    assert!(text.ends_with("not completely checked\n"));

    saved.signature["epoch"] = 2.into();
    let failed = saved.write()?;
    assert_eq!(
        run(&[failed.path().as_os_str(), line.as_ref()])?,
        (
            Some(1),
            "check failed: the signature is not of the trusted key\n".to_owned()
        )
    );

    for arguments in [
        &[failed.path().as_os_str()][..],
        &[failed.path().as_os_str(), "key".as_ref()][..],
    ] {
        let (code, text) = run(arguments)?;
        assert_eq!(code, Some(2));
        assert!(text.starts_with("usage: "));
    }
    Ok(())
}

#[test]
fn the_command_checks_a_series() -> TestResult {
    let complete = Series::load("two key epochs")?;
    let (code, text) = run(&complete.arguments())?;
    assert_eq!(code, Some(0));
    assert!(text.ends_with("\nseries: complete\n"));

    let frozen = Series::load("a split Timeline frozen")?;
    assert_eq!(run(&frozen.arguments())?.0, Some(0));

    let partial = Series::load("a member not saved")?;
    let (code, text) = run(&partial.arguments())?;
    assert_eq!(code, Some(3));
    assert!(text.ends_with("\nseries: not complete\n"));

    let failed = Series::load("a key epoch without its key")?;
    assert_eq!(
        run(&failed.arguments())?,
        (
            Some(1),
            "check failed: volume directory 1: the signature is not of the trusted key\n"
                .to_owned()
        )
    );
    Ok(())
}

#[test]
fn a_series_command_needs_volumes_and_one_key_per_epoch() -> TestResult {
    let line = key_line()?;
    let directory = Saved::load()?.write()?;
    let volume = directory.path().as_os_str();
    let (series, trusted) = (OsStr::new("--series"), OsStr::new("--trusted"));
    let key = OsStr::new(&line);
    for arguments in [
        &[series][..],
        &[series, volume][..],
        &[series, volume, trusted][..],
        &[series, trusted, key][..],
        &[series, volume, trusted, volume][..],
        &[series, volume, trusted, key, key][..],
    ] {
        let (code, text) = run(arguments)?;
        assert_eq!(code, Some(2), "{arguments:?}");
        assert!(text.starts_with("usage: "));
    }
    assert_eq!(run(&[series, volume, trusted, key])?.0, Some(0));
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_key_that_is_not_text_is_a_usage_error() -> TestResult {
    use std::os::unix::ffi::OsStrExt;

    let directory = Saved::load()?.write()?;
    let (code, text) = run(&[directory.path().as_os_str(), OsStr::from_bytes(&[0xff])])?;
    assert_eq!(code, Some(2));
    assert!(text.starts_with("usage: "));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn a_report_that_cannot_be_written_fails_the_command() -> TestResult {
    let full = fs::OpenOptions::new().write(true).open("/dev/full")?;
    let status = Command::new(env!("CARGO_BIN_EXE_pos-subject-export-verifier"))
        .arg(Saved::load()?.write()?.path())
        .arg(key_line()?)
        .stdout(full)
        .status()?;
    assert_eq!(status.code(), Some(1));
    Ok(())
}
