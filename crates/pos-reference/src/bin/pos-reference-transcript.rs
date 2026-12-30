//! Standalone offline check of one recorded client transcript.
//!
//! `pos-reference-transcript <openapi.json> <rules.json> <transcript.json> <outcome.cbor>`
//! writes the canonical outcome and exits 0 when the transcript passes, 1 when it breaks a
//! rule, 2 when it counts as not executed and 3 when the check itself cannot run.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

use pos_reference::bounded_input::read_bounded;
use pos_reference::client_transcript::{
    check_client_transcript_v1, ClientFixtureRulesV1, GatewayContractV1, TranscriptRejectionV1,
    TranscriptSetupErrorV1, MAX_TRANSCRIPT_BYTES,
};

const MAX_CONTRACT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RULES_BYTES: u64 = 1024 * 1024;

fn main() -> ExitCode {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let (code, line) = run(&arguments).unwrap_or_else(|error| (3, format!("error {error}")));
    // The exit code already says the verdict.
    drop(writeln!(io::stdout(), "{line}"));
    ExitCode::from(code)
}

fn read(path: &OsStr, maximum: u64) -> Result<Vec<u8>, &'static str> {
    read_bounded(Path::new(path), maximum).map_err(|_| "input-unreadable")
}

/// The exit code and the line to print.
fn run(arguments: &[OsString]) -> Result<(u8, String), &'static str> {
    let [contract, rules, transcript, outcome] = arguments else {
        return Err("arguments-invalid");
    };
    let contract = GatewayContractV1::parse(&read(contract, MAX_CONTRACT_BYTES)?)
        .map_err(TranscriptSetupErrorV1::code)?;
    let rules = ClientFixtureRulesV1::parse(&read(rules, MAX_RULES_BYTES)?)
        .map_err(TranscriptSetupErrorV1::code)?;
    let maximum = MAX_TRANSCRIPT_BYTES as u64;
    // The bounded read refuses a large file without saying why.
    if fs::metadata(transcript).is_ok_and(|found| found.len() > maximum) {
        return Ok((2, "unavailable transcript-over-limit".to_owned()));
    }
    let Ok(transcript) = read(transcript, maximum) else {
        return Ok((2, "unavailable transcript-unreadable".to_owned()));
    };
    match check_client_transcript_v1(&contract, &rules, &transcript) {
        Ok(bytes) => {
            fs::write(outcome, &bytes).map_err(|_| "output-unwritable")?;
            let digest = blake3::hash(&bytes).to_hex();
            let pinned = blake3::Hash::from(contract.digest()).to_hex();
            Ok((0, format!("pass outcome {digest} contract {pinned}")))
        }
        Err(rejection @ TranscriptRejectionV1::Unavailable(_)) => {
            Ok((2, format!("unavailable {}", rejection.code())))
        }
        Err(rejection @ TranscriptRejectionV1::Fail { exchange, .. }) => {
            let line = format!("fail {} exchange {exchange}", rejection.code());
            Ok((1, line))
        }
    }
}
