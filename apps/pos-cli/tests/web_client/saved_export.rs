//! What "Save export" writes under Finish, against the stand-in Gateway.

use std::{collections::BTreeMap, fs, path::Path, process::Command};

use serde_json::{json, Value};

use super::{
    answers::{example, release, response, set_routes, signed_in, Page, Reply, Stub},
    journey::wait_for_download,
    rules::EXPORT,
    TestResult,
};

/// The path of the export, and of its member `index`.
fn route(index: Option<u8>) -> String {
    let member = index.map_or_else(String::new, |index| format!("/members/{index}"));
    format!("GET /v1/me/exports/{EXPORT}{member}")
}

/// The stand-in's bytes of member `index`, which it sends as they are printed.
fn member(index: u8) -> Value {
    json!({ "member": index })
}

/// The contract's signed export, whose list of contents is member 0 as the stand-in sends it.
fn listed() -> TestResult<Value> {
    let (_, mut export) = response("export-signed")?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"PiglorOS.GatewayExportManifest.v2\0");
    hasher.update(member(0).to_string().as_bytes());
    export["repro_manifest"]["digest"] = json!(hasher.finalize().to_hex().to_string());
    Ok(export)
}

/// A host whose export reads answer `pages` in turn, and which serves its three members.
fn exporting<const N: usize>(stub: &Stub, pages: [Value; N]) -> TestResult {
    set_routes(stub)?;
    stub.on("POST /v1/me/exports", [example("export-admitted")?]);
    stub.on(&route(None), pages.map(|page| Reply::Answer(200, page)));
    for index in 0..3 {
        stub.on(
            &route(Some(index)),
            [Reply::Answer(200, member(index))],
        );
    }
    Ok(())
}

/// Sign in, make an export and wait for it to be shown.
fn shown(stub: &Stub) -> TestResult<Page> {
    let mut page = signed_in(stub)?;
    page.browser.run(&[
        "t.click('Finish')",
        "document.querySelector('form[aria-label=\"Export your data\"] \
         label:last-of-type input').click()",
        "t.click('Make the export', 'Export your data')",
        "t.sees('3 members')",
    ])?;
    Ok(page)
}

/// The files of the saved archive, unpacked by a ZIP reader that checks them.
fn saved(downloads: &Path) -> TestResult<BTreeMap<String, String>> {
    let archive = wait_for_download(downloads)?;
    let name = format!("export-{EXPORT}.zip");
    assert!(archive.ends_with(name), "{archive:?}");
    let folder = tempfile::tempdir()?;
    let unpacked = Command::new("python3")
        .args(["-m", "zipfile", "-e"])
        .arg(&archive)
        .arg(folder.path())
        .status()?;
    assert!(unpacked.success());
    let mut files = BTreeMap::new();
    for below in ["", "members/"] {
        for entry in fs::read_dir(folder.path().join(below))? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                let name = format!("{below}{}", entry.file_name().to_string_lossy());
                files.insert(name, fs::read_to_string(entry.path())?);
            }
        }
    }
    Ok(files)
}

/// Require that the browser was given no archive.
fn nothing_saved(downloads: &Path) -> TestResult {
    for entry in fs::read_dir(downloads)? {
        let path = entry?.path();
        let extension = path.extension().unwrap_or_default();
        assert_ne!(extension, "zip", "{path:?}");
    }
    Ok(())
}

/// The members `indexes` as the files of a saved export.
fn members(indexes: &[u8]) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();
    for &index in indexes {
        let name = format!("members/{index}.cbor");
        files.insert(name, member(index).to_string());
    }
    files
}

#[test]
fn a_signed_export_is_saved_with_its_signature_and_every_member() -> TestResult {
    let stub = Stub::start()?;
    let export = listed()?;
    let mut first = export.clone();
    first["members"] = json!([export["members"][0], export["members"][1]]);
    first["next_cursor"] = json!(format!("e1.{EXPORT}.0.2"));
    let mut second = export.clone();
    second["members"] = json!([export["members"][2]]);
    // The view reads the first page, and the save reads both.
    exporting(&stub, [first.clone(), first, second])?;
    let mut page = shown(&stub)?;
    page.browser.run(&[
        "t.click('Save export')",
        "t.sees('It holds signature.json as the Gateway sent it.')",
    ])?;
    page.browser.holds("!t.text().includes('not saved')")?;
    let mut files = saved(page.downloads())?;
    let signature = files.remove("signature.json").ok_or("a signature")?;
    assert_eq!(
        serde_json::from_str::<Value>(&signature)?,
        export["manifest_signature"]
    );
    assert_eq!(files, members(&[0, 1, 2]));
    page.browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn an_unsigned_export_is_saved_without_a_signature() -> TestResult {
    let stub = Stub::start()?;
    let mut export = listed()?;
    export["repro_manifest"]["signature"] = json!("unsigned");
    export
        .as_object_mut()
        .ok_or("an export")?
        .remove("manifest_signature");
    exporting(&stub, [export])?;
    let mut page = shown(&stub)?;
    page.browser.run(&[
        "t.click('Save export')",
        "t.sees('The export is unsigned: there is no signature.json')",
    ])?;
    assert_eq!(saved(page.downloads())?, members(&[0, 1, 2]));
    page.browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn nothing_is_saved_while_member_0_does_not_match_the_export() -> TestResult {
    let stub = Stub::start()?;
    exporting(&stub, [listed()?])?;
    stub.on(&route(Some(0)), [Reply::Answer(200, member(9))]);
    let mut page = shown(&stub)?;
    page.browser
        .run(&["t.click('Save export')", "t.sees('Nothing was saved.')"])?;
    // The save starts again from the page, three times in all.
    assert_eq!(stub.seen(&route(Some(0))).len(), 3);
    assert_eq!(stub.seen(&route(None)).len(), 4);
    nothing_saved(page.downloads())?;

    // An erasure that came between is over at the next start.
    stub.on(
        &route(Some(0)),
        [Reply::Answer(200, member(9)), Reply::Answer(200, member(0))],
    );
    page.browser.run(&[
        "t.click('Save export')",
        "t.sees('Member 0 matches the export.')",
    ])?;
    assert_eq!(stub.seen(&route(Some(0))).len(), 5);
    saved(page.downloads())?;
    page.browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_member_that_has_lost_its_bytes_is_reported_as_not_saved() -> TestResult {
    let stub = Stub::start()?;
    exporting(&stub, [listed()?])?;
    stub.on(&route(Some(1)), [example("export-member-deleted")?]);
    let mut page = shown(&stub)?;
    page.browser.run(&[
        "t.click('Save export')",
        "t.sees('Members not saved: 1. The export is not completely checked.')",
    ])?;
    let mut files = saved(page.downloads())?;
    assert!(files.remove("signature.json").is_some());
    assert_eq!(files, members(&[0, 2]));
    page.browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn nothing_is_saved_once_the_view_was_left() -> TestResult {
    let stub = Stub::start()?;
    exporting(&stub, [listed()?])?;
    stub.on(&route(Some(1)), [Reply::Held(200, member(1))]);
    let mut page = shown(&stub)?;
    page.browser.run(&["t.click('Save export')"])?;
    stub.wait_for(&route(Some(1)), 1)?;
    page.browser.run(&["t.click('Author')"])?;
    release(&stub, &mut page.browser)?;
    nothing_saved(page.downloads())?;
    // Neither of the members after the held one is asked for.
    assert_eq!(stub.seen(&route(Some(2))).len(), 0);
    assert_eq!(stub.seen(&route(Some(0))).len(), 0);
    page.browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn no_later_page_is_read_once_the_view_was_left() -> TestResult {
    let stub = Stub::start()?;
    let export = listed()?;
    let mut first = export.clone();
    first["next_cursor"] = json!(format!("e1.{EXPORT}.0.2"));
    exporting(&stub, [first.clone()])?;
    let mut page = shown(&stub)?;
    stub.on(&route(None), [Reply::Held(200, first)]);
    page.browser.run(&["t.click('Save export')"])?;
    stub.wait_for(&route(None), 2)?;
    page.browser.run(&["t.click('Author')"])?;
    release(&stub, &mut page.browser)?;
    assert_eq!(stub.seen(&route(None)).len(), 2);
    assert_eq!(stub.seen(&route(Some(1))).len(), 0);
    nothing_saved(page.downloads())?;
    page.browser.assert_clean(&page.url);
    Ok(())
}

#[test]
fn a_signed_export_without_its_signature_is_not_saved() -> TestResult {
    let stub = Stub::start()?;
    let mut export = listed()?;
    export
        .as_object_mut()
        .ok_or("an export")?
        .remove("manifest_signature");
    exporting(&stub, [export])?;
    let mut page = shown(&stub)?;
    page.browser.run(&[
        "t.click('Save export')",
        "t.sees(\"signature contradicts itself. Nothing was saved.\")",
    ])?;
    assert_eq!(stub.seen(&route(Some(1))).len(), 0);
    nothing_saved(page.downloads())?;
    page.browser.assert_clean(&page.url);
    Ok(())
}
