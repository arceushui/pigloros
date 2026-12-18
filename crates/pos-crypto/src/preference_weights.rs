use std::fmt;

use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::strict_cbor::{Reader, StrictCborError};
use crate::subject_cbor;

pub const MAX_PREFERENCE_WEIGHTS_PLAINTEXT_BYTES: usize = 8_192;
pub const MAX_PREFERENCE_DIMENSIONS: usize = 64;
pub const MAX_PREFERENCE_DIMENSION_NAME_BYTES: usize = 64;

const STRUCTURE: u8 = 0;
const NAME: u8 = 1;
const WEIGHT: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum PreferenceWeightsErrorV1 {
    #[error("preference weights plaintext exceeds 8 KiB")]
    TooLarge,
    #[error("preference weights plaintext is not one deterministic CBOR map")]
    Encoding,
    #[error("preference weights entry count is out of range")]
    EntryCount,
    #[error("preference dimension name is invalid")]
    DimensionName,
    #[error("preference dimension names are not unique and sorted")]
    KeyOrder,
    #[error("preference weight is invalid")]
    Weight,
}

impl StrictCborError for PreferenceWeightsErrorV1 {
    fn invalid_encoding(ordinal: u8) -> Self {
        match ordinal {
            NAME => Self::DimensionName,
            WEIGHT => Self::Weight,
            _ => Self::Encoding,
        }
    }

    // Only a dimension name has a reader bound.
    fn bounds_exceeded(_: u8) -> Self {
        Self::DimensionName
    }
}

#[derive(Clone, Copy, PartialEq)]
pub struct PreferenceWeightV1 {
    pub score: f64,
    pub confidence: f64,
}

impl Zeroize for PreferenceWeightV1 {
    fn zeroize(&mut self) {
        self.score.zeroize();
        self.confidence.zeroize();
    }
}

impl PreferenceWeightV1 {
    fn is_admitted(self) -> bool {
        in_range(self.score, -1.0) && in_range(self.confidence, 0.0)
    }
}

impl fmt::Debug for PreferenceWeightV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PreferenceWeightV1(<redacted>)")
    }
}

fn in_range(value: f64, low: f64) -> bool {
    (low..=1.0).contains(&value) && value.to_bits() != (-0.0_f64).to_bits()
}

const fn is_name_byte(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-')
}

fn is_dimension_name(name: &str) -> bool {
    (1..=MAX_PREFERENCE_DIMENSION_NAME_BYTES).contains(&name.len())
        && name.bytes().all(is_name_byte)
}

fn checked_count(count: u64) -> Result<u64, PreferenceWeightsErrorV1> {
    if (1..=MAX_PREFERENCE_DIMENSIONS as u64).contains(&count) {
        Ok(count)
    } else {
        Err(PreferenceWeightsErrorV1::EntryCount)
    }
}

fn admit<'n>(
    previous: &str,
    name: &'n str,
    weight: PreferenceWeightV1,
) -> Result<&'n str, PreferenceWeightsErrorV1> {
    if !is_dimension_name(name) {
        Err(PreferenceWeightsErrorV1::DimensionName)
    } else if (previous.len(), previous) >= (name.len(), name) {
        Err(PreferenceWeightsErrorV1::KeyOrder)
    } else if weight.is_admitted() {
        Ok(name)
    } else {
        Err(PreferenceWeightsErrorV1::Weight)
    }
}

fn read_entry<'a>(
    reader: &mut Reader<'a, PreferenceWeightsErrorV1>,
    previous: &str,
    visit: &mut dyn FnMut(&str, PreferenceWeightV1),
) -> Result<&'a str, PreferenceWeightsErrorV1> {
    reader.at(NAME);
    reader
        .text(MAX_PREFERENCE_DIMENSION_NAME_BYTES)
        .and_then(|name| {
            reader.at(WEIGHT);
            reader
                .fixed_array(2)
                .and_then(|()| reader.float())
                .and_then(|score| {
                    reader
                        .float()
                        .map(|confidence| PreferenceWeightV1 { score, confidence })
                })
                .and_then(|weight| admit(previous, name, weight).map(|name| (name, weight)))
                .map(|(name, weight)| {
                    visit(name, weight);
                    name
                })
        })
}

fn parse(
    plaintext: &[u8],
    visit: &mut dyn FnMut(&str, PreferenceWeightV1),
) -> Result<(), PreferenceWeightsErrorV1> {
    if plaintext.len() > MAX_PREFERENCE_WEIGHTS_PLAINTEXT_BYTES {
        return Err(PreferenceWeightsErrorV1::TooLarge);
    }
    let mut reader = Reader::new(plaintext);
    reader.at(STRUCTURE);
    reader
        .head()
        .and_then(|(major, count)| {
            if major == 5 {
                checked_count(count)
            } else {
                Err(PreferenceWeightsErrorV1::Encoding)
            }
        })
        .and_then(|count| {
            (0..count).try_fold("", |previous, _| read_entry(&mut reader, previous, visit))
        })
        .and_then(|_| {
            reader.at(STRUCTURE);
            reader.finish()
        })
}

/// # Errors
/// Returns the closed [`PreferenceWeightsErrorV1`] of the first rule broken.
pub fn validate_preference_weights(plaintext: &[u8]) -> Result<(), PreferenceWeightsErrorV1> {
    parse(plaintext, &mut |_, _| {})
}

#[derive(Clone, PartialEq)]
struct Dimensions(Zeroizing<Vec<(String, PreferenceWeightV1)>>);

#[derive(Clone, PartialEq)]
pub struct PreferenceWeightsV1 {
    dimensions: Dimensions,
}

impl PreferenceWeightsV1 {
    /// # Errors
    /// Returns [`PreferenceWeightsErrorV1::EntryCount`] for no dimensions or
    /// more than 64, [`PreferenceWeightsErrorV1::DimensionName`] for an
    /// invalid name, [`PreferenceWeightsErrorV1::KeyOrder`] for a repeated
    /// name, and [`PreferenceWeightsErrorV1::Weight`] for a weight out of its
    /// domain.
    pub fn new(
        dimensions: Vec<(String, PreferenceWeightV1)>,
    ) -> Result<Self, PreferenceWeightsErrorV1> {
        let mut dimensions = Dimensions(Zeroizing::new(dimensions));
        dimensions.0.sort_unstable_by(|(left, _), (right, _)| {
            left.len().cmp(&right.len()).then_with(|| left.cmp(right))
        });
        checked_count(dimensions.0.len() as u64)
            .and_then(|_| {
                dimensions
                    .0
                    .iter()
                    .try_fold("", |previous, (name, weight)| {
                        admit(previous, name, *weight)
                    })
                    .map(|_| ())
            })
            .map(|()| Self { dimensions })
    }

    /// # Errors
    /// As [`validate_preference_weights`].
    pub fn decode(plaintext: &[u8]) -> Result<Self, PreferenceWeightsErrorV1> {
        let mut dimensions = Dimensions(Zeroizing::new(Vec::with_capacity(
            MAX_PREFERENCE_DIMENSIONS,
        )));
        let parsed = parse(plaintext, &mut |name, weight| {
            dimensions.0.push((name.to_owned(), weight));
        });
        parsed.map(|()| Self { dimensions })
    }

    pub fn dimensions(&self) -> impl Iterator<Item = (&str, PreferenceWeightV1)> {
        self.dimensions
            .0
            .iter()
            .map(|(name, weight)| (name.as_str(), *weight))
    }

    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut output = Zeroizing::new(Vec::with_capacity(MAX_PREFERENCE_WEIGHTS_PLAINTEXT_BYTES));
        subject_cbor::head(&mut output, 5, self.dimensions.0.len() as u64);
        for (name, weight) in &*self.dimensions.0 {
            subject_cbor::text(&mut output, name);
            subject_cbor::head(&mut output, 4, 2);
            subject_cbor::float(&mut output, weight.score);
            subject_cbor::float(&mut output, weight.confidence);
        }
        output
    }
}

impl fmt::Debug for PreferenceWeightsV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreferenceWeightsV1")
            .field("dimensions", &self.dimensions.0.len())
            .finish_non_exhaustive()
    }
}
