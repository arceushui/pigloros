//! Throwaway measurement of saving a series with each client; never merged.

use std::{
    fs,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

use piglor_gateway::mode_profile::{attach_offline_writer_v1, GatewayModeProfileIdV1};
use pos_core::{CanonicalBytes, EntityId, EventDraft, Kind};
use serde_json::json;

use super::{
    cdp::Browser,
    clean_room::{export_consent, Cli, ServedHost},
    committed_client,
    journey::sign_in,
    open_host, provision, serve_gateway, Host, SetupFiles, TestResult, Web,
};

const MIB: usize = 1024 * 1024;
const RUNS: usize = 3;

fn seed(store: &str, person: EntityId) -> TestResult {
    let mut host = open_host(store)?;
    attach_offline_writer_v1(host.gateway_mode_binding())?;
    host.assign_test_person_key(person)?;
    let mut sets = vec![(32 * 1024, 1_024_usize), (128, 256 * 1024)];
    sets.extend(std::iter::repeat((16, 4 * 1024)).take(100));
    let mut bytes = 0;
    for (count, length) in sets {
        let timeline = host
            .command_sender()?
            .create_owned_timeline("series", person)?
            .id();
        let batch = (32 * MIB / length).clamp(1, 4_096);
        let mut left = count;
        while left > 0 {
            let here = batch.min(left);
            left -= here;
            let drafts = vec![
                EventDraft::new(
                    person,
                    Kind::new("note.kept"),
                    CanonicalBytes::from_vec(vec![7; length]),
                );
                here
            ];
            host.command_sender()?.append(timeline, &drafts)?;
            bytes += here * length;
        }
    }
    eprintln!("M|clients|note|102 Timelines, payload bytes={bytes}");
    Ok(())
}

/// The proportional set size of every Chrome process, in KiB.
fn chrome_kib() -> u64 {
    let Ok(processes) = fs::read_dir("/proc") else {
        return 0;
    };
    processes
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            fs::read_to_string(path.join("comm")).is_ok_and(|comm| comm.contains("chrome"))
        })
        .filter_map(|path| fs::read_to_string(path.join("smaps_rollup")).ok())
        .filter_map(|rollup| {
            rollup
                .lines()
                .find_map(|line| line.strip_prefix("Pss:"))
                .and_then(|rest| rest.split_whitespace().next()?.parse::<u64>().ok())
        })
        .sum()
}

fn saved_files(directory: &Path) -> TestResult<(usize, u64)> {
    let mut files = 0;
    let mut bytes = 0;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.path().extension().is_some_and(|it| it == "zip") {
            files += 1;
            bytes += entry.metadata()?.len();
        }
    }
    Ok((files, bytes))
}

fn web_save(url: &str, person: &str, run: usize) -> TestResult {
    let downloads = tempfile::tempdir()?;
    let mut browser = Browser::start(downloads.path())?;
    browser.open(url)?;
    sign_in(&mut browser, person, "Local mode")?;
    browser.run(&[
        "t.click('Finish')",
        "document.querySelectorAll('form[aria-label=\"Export your data\"] input')[3].click()",
    ])?;
    let making = Instant::now();
    browser.run(&[
        "t.click('Make the export', 'Export your data')",
        "t.sees('was accepted.', 'Export your data')",
        "t.sees('Volume 1 of a series.')",
    ])?;
    let made = making.elapsed();
    let idle = chrome_kib();
    let peak = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (peak, stop) = (Arc::clone(&peak), Arc::clone(&stop));
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                peak.fetch_max(chrome_kib(), Ordering::Relaxed);
                thread::sleep(Duration::from_millis(50));
            }
        })
    };
    let saving = Instant::now();
    browser.run(&["t.click('Save export')"])?;
    let ended = "document.body.innerText.includes('The series has no more volumes.') \
                 || document.body.innerText.includes('is not fully saved')";
    while browser.eval(ended)? != json!(true) {
        assert!(
            saving.elapsed() < Duration::from_secs(900),
            "the save hangs"
        );
        thread::sleep(Duration::from_millis(100));
    }
    let saved = saving.elapsed();
    stop.store(true, Ordering::Relaxed);
    sampler.join().map_err(|_| "the sampler")?;
    browser.holds("document.body.innerText.includes('The series has no more volumes.')")?;
    thread::sleep(Duration::from_secs(2));
    let (files, bytes) = saved_files(downloads.path())?;
    eprintln!(
        "M|web|run {run}|first_export_ms={:.0} save_ms={:.0} files={files} zip_bytes={bytes} \
         chrome_pss_before_kib={idle} chrome_pss_peak_kib={}",
        made.as_secs_f64() * 1e3,
        saved.as_secs_f64() * 1e3,
        peak.load(Ordering::Relaxed),
    );
    browser.close()?;
    Ok(())
}

#[test]
#[ignore = "a measurement, run by its own workflow"]
fn measure_client_saves() -> TestResult {
    let client = committed_client();
    let files = SetupFiles::write(&client)?;
    let mode = GatewayModeProfileIdV1::Local;
    provision(&files.store, mode, &files.document, &files.person)?;
    files.provision_world_bodies()?;
    seed(&files.store, EntityId::from_ulid(files.person.parse()?))?;
    let host = Host {
        gateway: serve_gateway(&files.store, mode)?,
        directory: files.directory,
        person: files.person,
        governance: files.governance,
    };
    let web = Web::start(&client, host.gateway.address)?;
    let url = format!("http://localhost:{}/", web.port);
    for run in 0..RUNS {
        web_save(&url, &host.person, run)?;
    }
    let served = ServedHost::announced(&json!({
        "process": std::process::id(),
        "address": host.gateway.address.to_string(),
        "person": host.person,
        "governance": host.governance,
    }))?;
    for run in 0..RUNS {
        let cli = Cli::new(&served)?;
        export_consent(&cli, mode)?;
        let receipt = cli.data(&["export", "create", "--acknowledge-external-copies"])?;
        let id = receipt["request_id"].as_str().ok_or("an id")?.to_owned();
        let directory = cli.path("saved");
        let directory = directory.to_str().ok_or("UTF-8")?;
        let saving = Instant::now();
        let ran = cli.run(&["export", "save", &id, "--dir", directory, "--series"])?;
        eprintln!(
            "M|cli|run {run}|save_series_ms={:.0} exit={:?}",
            saving.elapsed().as_secs_f64() * 1e3,
            ran.code,
        );
        assert_eq!(ran.code, Some(0), "{}", ran.report);
    }
    Ok(())
}
