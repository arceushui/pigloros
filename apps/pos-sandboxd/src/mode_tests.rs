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
