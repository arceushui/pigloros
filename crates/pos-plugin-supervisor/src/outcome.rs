use pos_plugin_release::ContentValidationV1;
use pos_runtime::community_plugin_host::{
    CommunityPluginHostErrorV1, CommunityPluginModeV1, HostFailureClassV1, MemberPassV1, MeteringV1,
};

use crate::adapter::{CommunityInvocationReceiptV1, OutputUsageV1, ReceiptDispositionV1};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommunityPluginSubjectResultV1 {
    Staged {
        output_digest: Option<[u8; 32]>,
        metering: Option<MeteringV1>,
        output_usage: Option<OutputUsageV1>,
    },
    Committed {
        output_digest: Option<[u8; 32]>,
        metering: Option<MeteringV1>,
        output_usage: Option<OutputUsageV1>,
    },
    Refused {
        error: &'static str,
        basis: Option<&'static str>,
        class: &'static str,
    },
    Trapped {
        trap_class: &'static str,
        class: &'static str,
    },
    Failed {
        error: &'static str,
        class: &'static str,
    },
    NotRun,
    Discarded,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommunityPluginSubjectOutcomeV1 {
    pub plugin_id: String,
    pub pmf1_digest: Option<[u8; 32]>,
    pub release_digest: Option<[u8; 32]>,
    pub tps1_digest: Option<[u8; 32]>,
    pub execution_profile_digest: Option<[u8; 32]>,
    pub tick: u64,
    pub mode: CommunityPluginModeV1,
    pub content_validation: ContentValidationV1,
    pub result: CommunityPluginSubjectResultV1,
}

impl CommunityPluginSubjectOutcomeV1 {
    #[must_use]
    pub fn assemble(
        entry: &MemberPassV1,
        tick: u64,
        mode: CommunityPluginModeV1,
        receipt: Option<&CommunityInvocationReceiptV1>,
    ) -> Self {
        let gated = entry.gate.as_ref().ok();
        Self {
            plugin_id: entry.expected_plugin_id.clone(),
            pmf1_digest: gated.map(|summary| summary.pmf1_digest),
            release_digest: gated.map(|summary| summary.release_digest),
            tps1_digest: gated.map(|summary| summary.tps1_digest),
            execution_profile_digest: receipt
                .and_then(|receipt| receipt.negotiated.execution_profile_digest()),
            tick,
            mode: receipt.map_or(mode, |receipt| receipt.negotiated.mode()),
            content_validation: entry.content_validation,
            result: result_of(entry, receipt),
        }
    }
}

fn result_of(
    entry: &MemberPassV1,
    receipt: Option<&CommunityInvocationReceiptV1>,
) -> CommunityPluginSubjectResultV1 {
    entry
        .gate
        .as_ref()
        .err()
        .map(|error| refused(*error))
        .or_else(|| receipt.map(receipt_result))
        .or_else(|| entry.launch_failure.map(of_failure))
        .unwrap_or(CommunityPluginSubjectResultV1::NotRun)
}

fn receipt_result(receipt: &CommunityInvocationReceiptV1) -> CommunityPluginSubjectResultV1 {
    receipt.failure.map_or_else(|| settled(receipt), of_failure)
}

const fn settled(receipt: &CommunityInvocationReceiptV1) -> CommunityPluginSubjectResultV1 {
    match receipt.disposition {
        ReceiptDispositionV1::Staged => CommunityPluginSubjectResultV1::Staged {
            output_digest: receipt.output_digest,
            metering: receipt.metering,
            output_usage: receipt.output_usage,
        },
        ReceiptDispositionV1::Committed => CommunityPluginSubjectResultV1::Committed {
            output_digest: receipt.output_digest,
            metering: receipt.metering,
            output_usage: receipt.output_usage,
        },
        ReceiptDispositionV1::Discarded => CommunityPluginSubjectResultV1::Discarded,
    }
}

const fn of_failure(error: CommunityPluginHostErrorV1) -> CommunityPluginSubjectResultV1 {
    match error {
        CommunityPluginHostErrorV1::ComponentTrap { class, .. } => {
            CommunityPluginSubjectResultV1::Trapped {
                trap_class: class.name(),
                class: error.class().name(),
            }
        }
        _ => by_class(error),
    }
}

const fn by_class(error: CommunityPluginHostErrorV1) -> CommunityPluginSubjectResultV1 {
    match error.class() {
        HostFailureClassV1::PreExecutionRejection => refused(error),
        HostFailureClassV1::Authoritative | HostFailureClassV1::Operational => failed(error),
    }
}

const fn failed(error: CommunityPluginHostErrorV1) -> CommunityPluginSubjectResultV1 {
    CommunityPluginSubjectResultV1::Failed {
        error: error.name(),
        class: error.class().name(),
    }
}

const fn refused(error: CommunityPluginHostErrorV1) -> CommunityPluginSubjectResultV1 {
    CommunityPluginSubjectResultV1::Refused {
        error: error.name(),
        basis: error.basis_name(),
        class: error.class().name(),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
