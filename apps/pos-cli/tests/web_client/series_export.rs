//! The committed client saving a series of volumes from the in-process Gateway: every volume
//! and every member. One volume holds at most 64 mode-binding epochs, so a Timeline with an
//! Event at each of 65 makes a series of few bytes.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};

use piglor_gateway::mode_profile::{
    attach_offline_writer_v1, migrate_gateway_mode_v1, GatewayModeProfileIdV1,
};
use pos_core::{CanonicalBytes, EntityId, EventDraft, Kind, TimelineId};
use pos_runtime::{
    decode_export_events_member_v1, decode_export_manifest_v3, export_member_digest_v1,
    ExportEventRowV1, ExportManifestV3,
};
use ulid::Ulid;

use super::{
    cdp::Browser, committed_client, journey::sign_in, open_host, provision, serve_gateway, Host,
    SetupFiles, TestResult, Web,
};

/// One more than the mode-binding epochs one volume holds.
const EPOCHS: u8 = 65;

/// A part of a Timeline as a volume holds it: its Timeline, first sequence and payloads.
type Part = (TimelineId, u64, Vec<Vec<u8>>);

#[test]
fn every_volume_and_member_of_a_series_is_saved() -> TestResult {
    let client = committed_client();
    let files = SetupFiles::write(&client)?;
    let mode = GatewayModeProfileIdV1::Local;
    provision(&files.store, mode, &files.document, &files.person)?;
    files.provision_world_bodies()?;
    let person = EntityId::from_ulid(files.person.parse()?);
    let parts = seed(&files.store, person)?;
    let host = Host {
        gateway: serve_gateway(&files.store, mode)?,
        directory: files.directory,
        person: files.person,
        governance: files.governance,
    };
    let web = Web::start(&client, host.gateway.address)?;
    let url = format!("http://localhost:{}/", web.port);
    let downloads = tempfile::tempdir()?;

    let mut browser = Browser::start(downloads.path())?;
    browser.open(&url)?;
    sign_in(&mut browser, &host.person, "Local mode")?;
    browser.run(&[
        "t.click('Finish')",
        "document.querySelectorAll('form[aria-label=\"Export your data\"] input')[3].click()",
        "t.click('Make the export', 'Export your data')",
        "t.sees('was accepted.', 'Export your data')",
        "t.sees('Volume 1 of a series.')",
        "t.click('Save export')",
        "t.sees('Volume 2 of its series:')",
        "t.sees('Volume 3 of its series:')",
        "t.sees('The series has no more volumes.')",
    ])?;
    let mut volumes = wait_for_archives(downloads.path(), 3)?
        .iter()
        .map(|archive| unpack(archive))
        .collect::<TestResult<Vec<_>>>()?;
    browser.holds(
        "!t.text().includes('Members not saved') && !t.text().includes('is not fully saved')",
    )?;
    browser.assert_clean(&url);
    browser.close()?;

    volumes.sort_by_key(|volume| volume.manifest.series.volume);
    assert_series(&volumes);
    // The two small Timelines, then the large one cut at the 64th epoch.
    let saved = volumes
        .iter()
        .map(|volume| volume_parts(volume, person))
        .collect::<TestResult<Vec<_>>>()?;
    let [one, two, long] = parts;
    let (head, tail) = long.split_at(usize::from(EPOCHS - 1));
    let first = |payloads: Vec<Vec<u8>>, id: u128| (timeline(id), 1, payloads);
    assert_eq!(
        saved,
        vec![
            vec![first(one, 1), first(two, 2)],
            vec![first(head.to_vec(), 3)],
            vec![(timeline(3), u64::from(EPOCHS), tail.to_vec())],
        ]
    );
    Ok(())
}

const fn timeline(id: u128) -> TimelineId {
    TimelineId::from_ulid(Ulid(id))
}

/// Give `person` two Timelines of one Event and a third with an Event at each of [`EPOCHS`]
/// mode-binding epochs, and answer the payloads of each.
fn seed(store: &str, person: EntityId) -> TestResult<[Vec<Vec<u8>>; 3]> {
    let local = GatewayModeProfileIdV1::Local;
    let other = GatewayModeProfileIdV1::AirGapped;
    let mut payloads: [Vec<Vec<u8>>; 3] = Default::default();
    for (id, own) in (1..=3).zip(&mut payloads) {
        let mut host = open_host(store)?;
        attach_offline_writer_v1(host.gateway_mode_binding())?;
        host.command_sender()?
            .create_owned_root_with_id(timeline(id), "series", person)?;
        own.push(vec![u8::try_from(id)?, 0]);
        append(&mut host, person, id, own)?;
    }
    let long = &mut payloads[2];
    for round in 1..EPOCHS {
        // An even number of migrations ends in the Local mode the Gateway serves.
        let (from, to) = if round % 2 == 1 {
            (local, other)
        } else {
            (other, local)
        };
        migrate_gateway_mode_v1(store, from, to)?;
        let mut host = open_host(store)?;
        attach_offline_writer_v1(host.gateway_mode_binding())?;
        long.push(vec![3, round]);
        append(&mut host, person, 3, long)?;
    }
    Ok(payloads)
}

/// Append an Event of `person` with the last of `payloads` to the Timeline `id`.
fn append(
    host: &mut pos_runtime::ErasureExecutionHostV1,
    person: EntityId,
    id: u128,
    payloads: &[Vec<u8>],
) -> TestResult {
    let payload = payloads.last().ok_or("a payload")?.clone();
    let draft = EventDraft::new(
        person,
        Kind::new("note.kept"),
        CanonicalBytes::from_vec(payload),
    );
    host.command_sender()?.append(timeline(id), &[draft])?;
    Ok(())
}

/// Wait until the browser has written the whole of `count` saved volumes.
fn wait_for_archives(directory: &Path, count: usize) -> TestResult<Vec<PathBuf>> {
    for _ in 0..600 {
        let done = fs::read_dir(directory)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "zip"))
            .collect::<Vec<_>>();
        if done.len() >= count {
            assert_eq!(done.len(), count, "{done:?}");
            return Ok(done);
        }
        thread::sleep(Duration::from_millis(50));
    }
    Err("not every volume was downloaded".into())
}

/// One saved volume: its manifest and the bytes of every member of it.
struct Saved {
    manifest: ExportManifestV3,
    members: BTreeMap<u64, Vec<u8>>,
}

/// Unpack `archive`, and require it to hold exactly the members its manifest lists, each
/// with the listed bytes.
fn unpack(archive: &Path) -> TestResult<Saved> {
    let folder = tempfile::tempdir()?;
    let unpacked = Command::new("python3")
        .args(["-m", "zipfile", "-e"])
        .arg(archive)
        .arg(folder.path())
        .status()?;
    assert!(unpacked.success());
    let mut members = BTreeMap::new();
    for entry in fs::read_dir(folder.path().join("members"))? {
        let path = entry?.path();
        let index = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or("a member file name")?
            .parse()?;
        members.insert(index, fs::read(&path)?);
    }
    let manifest = decode_export_manifest_v3(members.get(&0).ok_or("member 0")?)?;
    let name = format!("export-{}.zip", manifest.export_id);
    assert!(archive.ends_with(&name), "{}", archive.display());
    assert!(
        members
            .keys()
            .copied()
            .eq(0..=manifest.members.len().try_into()?),
        "{:?}",
        members.keys()
    );
    for (member, bytes) in manifest.members.iter().zip(members.values().skip(1)) {
        let content = member.row.content.ok_or("a member with bytes")?;
        assert_eq!(content.digest, export_member_digest_v1(bytes));
        assert_eq!(content.byte_size, u64::try_from(bytes.len())?);
    }
    Ok(Saved { manifest, members })
}

/// Require the volumes, in order, to be one whole series.
fn assert_series(volumes: &[Saved]) {
    let series = volumes.iter().map(|volume| &volume.manifest.series);
    assert!(series.clone().map(|each| each.volume).eq(1..=3));
    let first = volumes.first().map(|volume| volume.manifest.export_id);
    assert!(series.clone().all(|each| each.series_id == first));
    let before = volumes.iter().map(|volume| Some(volume.manifest.export_id));
    assert!(series
        .clone()
        .map(|each| each.previous_export_id)
        .eq(std::iter::once(None).chain(before).take(volumes.len())));
    assert!(series
        .map(|each| each.next.is_some())
        .eq([true, true, false]));
}

/// The parts of Timelines the data members of `volume` hold, in member order.
fn volume_parts(volume: &Saved, person: EntityId) -> TestResult<Vec<Part>> {
    volume
        .members
        .values()
        .skip(1)
        .map(|bytes| {
            let member = decode_export_events_member_v1(bytes, person)?;
            let payloads = member
                .rows
                .into_iter()
                .map(|row| match row {
                    ExportEventRowV1::Kept(event) => Ok(event.payload),
                    ExportEventRowV1::Withheld(reason) => Err(format!("withheld: {reason:?}")),
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok((member.timeline_id, member.first_local_seq, payloads))
        })
        .collect()
}
