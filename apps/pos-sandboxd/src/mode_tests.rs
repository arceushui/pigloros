//! The `terminal-hold` mode of the binary (ADR-069 R17-E7), with a short hold.
#![cfg(target_os = "linux")]

use std::{
    ffi::OsString,
    time::{Duration, Instant},
};

use super::{terminal_hold_mode, terminal_hold_within, ModeOutcome};

fn arguments(words: &[&str]) -> Vec<OsString> {
    words.iter().map(OsString::from).collect()
}

#[test]
fn the_hold_waits_for_its_limit_and_then_succeeds() {
    let started = Instant::now();
    let outcome = terminal_hold_within(&arguments(&["terminal-hold"]), Duration::from_millis(50));
    assert!(matches!(outcome, Some(ModeOutcome::Succeeded)));
    assert!(started.elapsed() >= Duration::from_millis(50));
}

/// The mode the binary dispatches on holds for its whole limit: a hold that returned at once
/// would end the cgroup the broker has not read yet.
#[test]
fn the_bare_hold_argument_keeps_the_process_alive() {
    let (finished, outcome) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let selected = terminal_hold_mode(&arguments(&["terminal-hold"]));
        finished.send(selected.is_some()).ok();
    });
    assert!(outcome.recv_timeout(Duration::from_millis(300)).is_err());
}

#[test]
fn only_the_bare_hold_argument_selects_the_hold() {
    for words in [
        &[][..],
        &["terminal-hold", "extra"][..],
        &["launch-barrier"][..],
        &["terminal-hold-"][..],
    ] {
        let started = Instant::now();
        assert!(terminal_hold_mode(&arguments(words)).is_none(), "{words:?}");
        assert!(started.elapsed() < Duration::from_secs(5), "{words:?}");
    }
}
