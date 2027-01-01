//! The pinned integer conversion of scores to weights and the chained choice.

use super::choice::ModelConfidenceV1;
use super::wire::{domain_hash, encoded, keyed_domain_hash, write_list, write_optional};
use super::{write_array, write_uint, AgentDecisionError};
use std::cmp::Reverse;

const WEIGHT_TOTAL: u64 = 1 << 20;
const WEIGHT_BITS: u32 = 20;
const TABLE_ENTRIES: u64 = 4096;
const LN2_Q24: u64 = 11_629_079;
const MAX_STEP_ENTRIES: usize = 256;
const MAX_STEPS: u32 = 3;
const MAX_MAGNITUDE: u64 = 1 << 31;

const DECODING_DOMAIN: &[u8] = b"PiglorOS.DecodingParameters.v1\0";
const WEIGHT_VECTOR_DOMAIN: &[u8] = b"PiglorOS.WeightVector.v1\0";

/// The integer decoding parameters of a pinned model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodingParametersV1 {
    /// 0 chooses greedily.
    pub temperature_milli: u32,
    /// 0 keeps every entry of a step.
    pub top_k: u16,
}

impl DecodingParametersV1 {
    /// 0 for greedy choice, 1 for sampling.
    #[must_use]
    pub fn mode(self) -> u8 {
        u8::from(self.temperature_milli != 0)
    }

    /// The decoding digest; `length_cap` is a render's and `None` for a decision.
    #[must_use]
    pub fn digest(self, length_cap: Option<u16>) -> [u8; 32] {
        let item = encoded(|output| {
            write_array(output, 5);
            write_uint(output, u64::from(self.temperature_milli));
            write_uint(output, u64::from(self.top_k));
            write_uint(output, u64::from(self.mode()));
            // Temperature and top-k act on each step on its own.
            write_uint(output, 0);
            write_optional(output, length_cap, |cap, output| {
                write_uint(output, u64::from(cap));
            });
        });
        domain_hash(DECODING_DOMAIN, &item)
    }
}

/// `T[j] = floor(2^30 * 2^(-j / 4096))`, computed with integers only.
struct ExponentialTable {
    /// `2^(-2^b / 4096)` in Q62 for `b` from 0 to 11.
    roots: [u128; 12],
}

impl ExponentialTable {
    fn new() -> Self {
        let mut roots = [0; 12];
        let mut root: u128 = 1 << 61;
        for slot in roots.iter_mut().rev() {
            root = (root << 62).isqrt();
            *slot = root;
        }
        Self { roots }
    }

    /// `T[index mod 4096]`: only the low 12 bits of `index` choose the roots.
    fn entry(&self, index: u64) -> u32 {
        let power = self
            .roots
            .iter()
            .zip(0_u32..)
            .filter(|(_, bit)| (index >> bit) & 1 == 1)
            .fold(1_u128 << 62, |power, (root, _)| (power * root) >> 62);
        u32::try_from(power >> 32).unwrap_or(u32::MAX)
    }
}

/// BLAKE3 of the exponential table as 4,096 big-endian u32.
#[must_use]
pub fn exponential_table_digest() -> [u8; 32] {
    let table = ExponentialTable::new();
    let mut hasher = blake3::Hasher::new();
    for index in 0..TABLE_ENTRIES {
        hasher.update(&table.entry(index).to_be_bytes());
    }
    hasher.finalize().into()
}

/// A log-probability as a Q24 fixed-point integer, rounded towards minus
/// infinity and floored at `-2^31`.
fn fixed_point(score: f32) -> Result<i64, AgentDecisionError> {
    if score.is_nan() || score > 0.0 {
        return Err(AgentDecisionError::InvalidChoiceStep);
    }
    let bits = score.to_bits();
    let field = (bits >> 23) & 0xff;
    let mantissa = u64::from(bits & 0x007f_ffff) + (u64::from(field != 0) << 23);
    let exponent = field.max(1);
    let magnitude = if exponent >= 126 {
        mantissa << (exponent - 126).min(40)
    } else {
        mantissa.div_ceil(1 << (126 - exponent).min(63))
    };
    Ok(-i64::try_from(magnitude.min(MAX_MAGNITUDE)).unwrap_or(i64::MAX))
}

/// The weights of one scored step in parts per 2^20, summing to exactly 2^20,
/// from the step's log-probabilities in entry order.
///
/// # Errors
///
/// Returns [`AgentDecisionError::InvalidChoiceStep`] for no entry, more than
/// 256, or a score that is positive or not a number.
pub fn step_weights_v1(
    scores: &[f32],
    decoding: DecodingParametersV1,
) -> Result<Vec<u32>, AgentDecisionError> {
    if !(1..=MAX_STEP_ENTRIES).contains(&scores.len()) {
        return Err(AgentDecisionError::InvalidChoiceStep);
    }
    let fixed = scores
        .iter()
        .map(|&score| fixed_point(score))
        .collect::<Result<Vec<_>, _>>()?;
    let mut order: Vec<usize> = (0..fixed.len()).collect();
    // Stable, so that of equal scores the lower index ranks first.
    order.sort_by_key(|&index| Reverse(fixed[index]));
    Ok(normalized(&raw_weights(&fixed, &order, decoding)))
}

fn raw_weights(fixed: &[i64], order: &[usize], decoding: DecodingParametersV1) -> Vec<u64> {
    let kept = match (decoding.temperature_milli, decoding.top_k) {
        (0, _) => 1,
        (_, 0) => order.len(),
        (_, top_k) => usize::from(top_k),
    };
    let temperature = i64::from(decoding.temperature_milli);
    let table = ExponentialTable::new();
    let mut raw = vec![0; fixed.len()];
    for &index in order.iter().take(kept) {
        // Greedy choice keeps only the best entry, whose distance is zero.
        let tempered = ((fixed[index] - fixed[order[0]]) * 1000)
            .checked_div_euclid(temperature)
            .unwrap_or(0);
        let steps = tempered.unsigned_abs() * TABLE_ENTRIES / LN2_Q24;
        let shift = (steps / TABLE_ENTRIES).min(63);
        raw[index] = u64::from(table.entry(steps)) >> shift;
    }
    raw
}

fn normalized(raw: &[u64]) -> Vec<u32> {
    let total: u64 = raw.iter().sum();
    let mut weights: Vec<u32> = raw
        .iter()
        .map(|&weight| u32::try_from((weight << WEIGHT_BITS) / total).unwrap_or(u32::MAX))
        .collect();
    let given: u32 = weights.iter().sum();
    let largest = weights.iter().copied().fold(0, u32::max);
    let remainder = u32::try_from(WEIGHT_TOTAL).unwrap_or(u32::MAX) - given;
    if let Some(weight) = weights.iter_mut().find(|weight| **weight == largest) {
        *weight += remainder;
    }
    weights
}

/// One 64-bit draw chained through the steps of a decision.
///
/// The steps are the act, then the target, then the topic, each chosen by
/// inverse CDF from what the draw leaves over.
#[derive(Clone, Copy, Debug)]
pub struct ChoiceChainV1 {
    rest: u128,
    scale: u128,
    product: u128,
    steps: u32,
}

impl ChoiceChainV1 {
    #[must_use]
    pub fn new(seed_draw: u64) -> Self {
        Self {
            rest: u128::from(seed_draw),
            scale: 1 << 44,
            product: 1,
            steps: 0,
        }
    }

    /// Chooses the entry of the next step and returns its index.
    ///
    /// # Errors
    ///
    /// Returns [`AgentDecisionError::InvalidChoiceStep`] for weights that do
    /// not sum to 2^20, or a fourth step.
    pub fn step(&mut self, weights: &[u32]) -> Result<usize, AgentDecisionError> {
        let total: u64 = weights.iter().map(|&weight| u64::from(weight)).sum();
        let mut before = 0_u128;
        let chosen = weights
            .iter()
            .enumerate()
            .find(|&(_, &weight)| {
                let after = before + u128::from(weight);
                let found = self.rest < after * self.scale;
                before = if found { before } else { after };
                found
            })
            .filter(|_| total == WEIGHT_TOTAL && self.steps < MAX_STEPS);
        let Some((index, &weight)) = chosen else {
            return Err(AgentDecisionError::InvalidChoiceStep);
        };
        self.rest -= before * self.scale;
        self.scale = (self.scale * u128::from(weight)) >> WEIGHT_BITS;
        self.product *= u128::from(weight);
        self.steps += 1;
        Ok(index)
    }

    /// The product of the chosen weights in parts per 2^20, rounded down, and
    /// 1 where that gives 0, which would mean unknown.
    #[must_use]
    pub fn confidence(&self) -> ModelConfidenceV1 {
        let unscored = (MAX_STEPS - self.steps) * WEIGHT_BITS;
        let product = (self.product << unscored) >> (2 * WEIGHT_BITS);
        ModelConfidenceV1(u32::try_from(product).unwrap_or(u32::MAX).max(1))
    }
}

fn write_weights(weights: &[u32], output: &mut Vec<u8>) {
    write_list(output, weights, |&weight, output| {
        write_uint(output, u64::from(weight));
    });
}

/// The digest of the weight vectors of a decision.
///
/// A step that was not scored is `[1048576]` and a step the act does not have
/// is `None`. `content_key` is set when the content has read keys.
#[must_use]
pub fn weight_vector_digest(
    act: &[u32],
    target: Option<&[u32]>,
    topic: Option<&[u32]>,
    content_key: Option<&[u8; 32]>,
) -> [u8; 32] {
    let item = encoded(|output| {
        write_array(output, 3);
        write_weights(act, output);
        write_optional(output, target, write_weights);
        write_optional(output, topic, write_weights);
    });
    content_key.map_or_else(
        || domain_hash(WEIGHT_VECTOR_DOMAIN, &item),
        |key| keyed_domain_hash(key, WEIGHT_VECTOR_DOMAIN, &item),
    )
}
