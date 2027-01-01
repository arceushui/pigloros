//! What the Gateway's program hands over: files with the facts of its
//! database, and the texts of the key files that the database notes.

use std::fs::File;
use std::io::{self, Read as _};
use std::num::NonZeroU64;
use std::path::Path;

use pos_core::{ResidentNotedFileV1, ResidentStartFactsV1};
use pos_crypto::resident::channel::{
    ResidentInferenceFactsV1, ResidentSwitchOnFactsV1, MAX_RESIDENT_CHANNEL_BYTES,
};
use pos_crypto::resident::text::{ResidentNotedTextV1, ResidentNotedV1};

use super::words::OperatorErrorV1;
use super::{Result, INFERENCE};

fn read(path: &Path) -> io::Result<Vec<u8>> {
    // A longer file is cut short, and then has another form.
    let limit = MAX_RESIDENT_CHANNEL_BYTES as u64;
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit).read_to_end(&mut bytes))
        .map(|_| bytes)
}

pub(super) fn switch_on_facts(path: &Path) -> Result<ResidentSwitchOnFactsV1> {
    read(path)
        .ok()
        .and_then(|bytes| ResidentSwitchOnFactsV1::from_bytes(&bytes).ok())
        .ok_or(OperatorErrorV1::Facts)
}

pub(super) fn start_facts(path: &Path) -> Result<ResidentStartFactsV1> {
    read(path)
        .ok()
        .and_then(|bytes| ResidentInferenceFactsV1::from_bytes(&bytes).ok())
        .map(ResidentInferenceFactsV1::into_start_facts)
        .ok_or(OperatorErrorV1::Facts)
}

/// The noted key files that the operator entered, the last noted one first.
pub(super) fn noted_files(words: &[&str]) -> Result<Vec<ResidentNotedFileV1>> {
    words
        .iter()
        .map(|word| {
            ResidentNotedTextV1::from_text(word)
                .ok()
                .filter(|text| text.holder == INFERENCE)
                .map(|text| text.noted)
        })
        .collect::<Option<Vec<_>>>()
        .and_then(|texts| in_order(&texts))
        .ok_or(OperatorErrorV1::NotedText)
}

/// Takes exactly one text of the last noted file, or only the one that says
/// that there is none.
fn in_order(texts: &[ResidentNotedV1]) -> Option<Vec<ResidentNotedFileV1>> {
    if texts == [ResidentNotedV1::Nothing] {
        return Some(Vec::new());
    }
    let mut last = None;
    let mut earlier = Vec::new();
    for text in texts {
        match *text {
            ResidentNotedV1::Last { file_id, number } if last.is_none() => {
                last = Some(noted_file(file_id, number));
            }
            ResidentNotedV1::Earlier { file_id, number } => {
                earlier.push(noted_file(file_id, number));
            }
            ResidentNotedV1::Last { .. } | ResidentNotedV1::Nothing => return None,
        }
    }
    last.map(|last| std::iter::once(last).chain(earlier).collect())
}

/// The text of a file without a confirmed copy has the number zero.
const fn noted_file(file_id: [u8; 16], number: u64) -> ResidentNotedFileV1 {
    ResidentNotedFileV1 {
        file_id,
        number: NonZeroU64::new(number),
    }
}
