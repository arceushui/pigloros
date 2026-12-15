//! Pure host inputs of a counterfactual admission: the frozen-artifact port
//! and the Intervention authority decision.

pub mod authority;
pub mod frozen;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
