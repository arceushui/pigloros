mod output;
mod state;

use std::sync::Arc;
use std::time::Duration;

use pos_core::{Plugin, PluginId, TimelineId};
use pos_plugin_release::ContentValidationV1;
use pos_runtime::community_plugin_host::{
    CommunityPluginExecutionProfileV1, CommunityPluginHostAbiV1, CommunityPluginHostErrorV1,
    GatedCommunityReleaseV1, GuestPluginErrorV1, HostInputs, InvocationReportV1, MeteringV1,
    NegotiatedCommunityPluginV1, PluginInvocationV1, PluginOutputV1,
};
use pos_runtime::{
    DomainImplementationKindV1, Driver, ObservationView, PluginAvailabilityV1,
    PluginCompositionErrorV1, PluginIsolationV1, PluginPinFieldV1, PluginPinV1,
    PluginRegistrationV1, PluginRegistry, ProjectionKey, RuntimeError, ScheduledDriverBindingV1,
    StepOutput,
};
use zeroize::Zeroizing;

use self::output::{mapped_output, output_usage};
use self::state::Shared;
pub use self::state::{
    CommunityInvocationReceiptV1, CommunityPluginHandleV1, CommunityStateV1, OutputUsageV1,
    ReceiptDispositionV1, MAX_RETAINED_RECEIPTS_V1,
};
use crate::supervisor::{negotiate_expected, CommunityPluginSupervisorV1, UNAVAILABLE};

type Error = CommunityPluginHostErrorV1;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvocationContextV1 {
    pub invocation: PluginInvocationV1,
    pub host_inputs: HostInputs,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvocationBindingV1 {
    pub tick: u64,
    pub tps1_digest: [u8; 32],
    pub execution_profile_digest: Option<[u8; 32]>,
}

pub trait InvocationContextSourceV1: Send + Sync {
    /// # Errors
    /// Returns the closed host error that refuses the invocation.
    fn context(
        &mut self,
        timeline: TimelineId,
        observation: &ObservationView<'_>,
        binding: InvocationBindingV1,
    ) -> Result<InvocationContextV1, CommunityPluginHostErrorV1>;
}

pub struct CommunityDriverSettingsV1 {
    pub plugin_id: PluginId,
    pub name: &'static str,
    pub tick_interval: Duration,
    pub subscriptions: Vec<ProjectionKey>,
    pub supervisor: CommunityPluginSupervisorV1,
    pub source: Box<dyn InvocationContextSourceV1>,
    pub initial_state: CommunityStateV1,
}

/// Configuration for one community Driver adapter.
///
/// Only [`Self::from_gated()`] constructs this type; its negotiated release and
/// Component bytes are private so external crates cannot bypass the trust gate:
///
/// ```compile_fail,E0451
/// use pos_plugin_supervisor::CommunityDriverConfigV1;
///
/// let _config = CommunityDriverConfigV1 {
///     settings: todo!(),
///     negotiated: todo!(),
///     component: Vec::new(),
///     content_validation: todo!(),
/// };
/// ```
///
/// ```compile_fail,E0616
/// use pos_plugin_supervisor::CommunityDriverConfigV1;
///
/// fn read(config: &CommunityDriverConfigV1) {
///     let _negotiated = &config.negotiated;
/// }
/// ```
///
/// ```compile_fail,E0616
/// use pos_plugin_supervisor::CommunityDriverConfigV1;
///
/// fn read(config: &CommunityDriverConfigV1) {
///     let _component = &config.component;
/// }
/// ```
pub struct CommunityDriverConfigV1 {
    settings: CommunityDriverSettingsV1,
    negotiated: NegotiatedCommunityPluginV1,
    component: Vec<u8>,
    content_validation: ContentValidationV1,
}

impl CommunityDriverConfigV1 {
    /// # Errors
    /// Returns `ArtifactTrustDenied { NotActive }` for a mismatched plugin ID, or a
    /// negotiation refusal (`IncompatibleAbi`, `MissingFeature`, `CapabilityDenied`).
    pub fn from_gated(
        gated: GatedCommunityReleaseV1,
        host_abi: &CommunityPluginHostAbiV1,
        profile: &CommunityPluginExecutionProfileV1,
        expected_plugin_id: &str,
        settings: CommunityDriverSettingsV1,
    ) -> Result<Self, Error> {
        let negotiated = negotiate_expected(&gated, host_abi, profile, expected_plugin_id)?;
        Ok(Self {
            settings,
            negotiated,
            content_validation: gated.content_validation(),
            component: gated.into_component(),
        })
    }
}

pub struct CommunityDriverV1 {
    name: &'static str,
    tick_interval: Duration,
    subscriptions: Vec<ProjectionKey>,
    supervisor: CommunityPluginSupervisorV1,
    negotiated: NegotiatedCommunityPluginV1,
    component: Vec<u8>,
    content_validation: ContentValidationV1,
    source: Box<dyn InvocationContextSourceV1>,
    shared: Arc<Shared>,
    staged: Option<CommunityStateV1>,
}

impl CommunityDriverV1 {
    #[must_use]
    pub fn new(config: CommunityDriverConfigV1) -> (Self, CommunityPluginHandleV1) {
        let CommunityDriverConfigV1 {
            settings,
            negotiated,
            component,
            content_validation,
        } = config;
        let shared = Arc::new(Shared::new(settings.plugin_id, settings.initial_state));
        let handle = CommunityPluginHandleV1::new(Arc::clone(&shared));
        let driver = Self {
            name: settings.name,
            tick_interval: settings.tick_interval,
            subscriptions: settings.subscriptions,
            supervisor: settings.supervisor,
            negotiated,
            component,
            content_validation,
            source: settings.source,
            shared,
            staged: None,
        };
        (driver, handle)
    }

    fn ensure_available(&self) -> Result<(), RuntimeError> {
        match self.shared.availability() {
            PluginAvailabilityV1::Available => Ok(()),
            // Keep in step with the registry's own pass-time refusal in
            // `pos-runtime` `registry/availability.rs`: same error, same fields.
            availability => Err(PluginCompositionErrorV1::ImplementationUnavailable {
                plugin_id: self.shared.plugin_id(),
                availability,
            }
            .into()),
        }
    }

    fn binding(&self) -> Result<InvocationBindingV1, Error> {
        let profile = self.negotiated.execution_profile_digest();
        self.shared
            .peek(|authorization| InvocationBindingV1 {
                tick: authorization.tick(),
                tps1_digest: authorization.tps1_digest(),
                execution_profile_digest: profile,
            })
            .ok_or(UNAVAILABLE)
    }

    fn invoke(
        &mut self,
        timeline: TimelineId,
        observation: &ObservationView<'_>,
    ) -> Result<StepOutput, Error> {
        let context = self
            .binding()
            .and_then(|binding| self.source.context(timeline, observation, binding))?;
        let invocation = with_prior_state(context.invocation, self.shared.committed_state());
        let id = invocation.invocation_id;
        self.shared.set_invocation_id(id);
        let report = self
            .supervisor
            .drive(
                self.shared.take_authorization(),
                &self.negotiated,
                &self.component,
                &invocation,
                context.host_inputs,
            )
            .inspect_err(|failure| self.record(id, ReceiptParts::failed(*failure)))?;
        self.accept(id, report)
    }

    fn accept(
        &mut self,
        invocation_id: [u8; 16],
        report: InvocationReportV1<PluginOutputV1>,
    ) -> Result<StepOutput, Error> {
        let metering = Some(report.metering);
        match report.result {
            Err(guest) => {
                let parts = ReceiptParts {
                    metering,
                    guest_error: Some(guest),
                    ..ReceiptParts::failed(Error::GuestDeclaredFailure)
                };
                self.record(invocation_id, parts);
                Err(Error::GuestDeclaredFailure)
            }
            Ok(output) => {
                let staged = self.stage(&output);
                let parts = ReceiptParts {
                    output_digest: Some(output.output_digest),
                    metering,
                    output_usage: staged.is_ok().then(|| output_usage(&output)),
                    dropped_trace_annotations: output.trace_annotations.len(),
                    failure: staged.as_ref().err().copied(),
                    disposition: if staged.is_ok() {
                        ReceiptDispositionV1::Staged
                    } else {
                        ReceiptDispositionV1::Discarded
                    },
                    guest_error: None,
                };
                self.record(invocation_id, parts);
                staged
            }
        }
    }

    fn stage(&mut self, output: &PluginOutputV1) -> Result<StepOutput, Error> {
        let event_bytes = self.negotiated.limits().values().event_bytes;
        mapped_output(output, event_bytes).inspect(|_| {
            self.staged = Some(CommunityStateV1 {
                schema: output.next_state_schema,
                bytes: output.next_state_bytes.clone(),
            });
        })
    }

    fn record(&self, invocation_id: [u8; 16], parts: ReceiptParts) {
        self.shared.push_receipt(CommunityInvocationReceiptV1 {
            invocation_id,
            negotiated: self.negotiated.clone(),
            output_digest: parts.output_digest,
            metering: parts.metering,
            output_usage: parts.output_usage,
            dropped_trace_annotations: parts.dropped_trace_annotations,
            failure: parts.failure,
            guest_error: parts.guest_error,
            disposition: parts.disposition,
            content_validation: self.content_validation,
        });
    }
}

struct ReceiptParts {
    output_digest: Option<[u8; 32]>,
    metering: Option<MeteringV1>,
    output_usage: Option<OutputUsageV1>,
    dropped_trace_annotations: usize,
    failure: Option<Error>,
    guest_error: Option<GuestPluginErrorV1>,
    disposition: ReceiptDispositionV1,
}

impl ReceiptParts {
    const fn failed(failure: Error) -> Self {
        Self {
            output_digest: None,
            metering: None,
            output_usage: None,
            dropped_trace_annotations: 0,
            failure: Some(failure),
            guest_error: None,
            disposition: ReceiptDispositionV1::Discarded,
        }
    }
}

fn with_prior_state(
    invocation: PluginInvocationV1,
    mut state: CommunityStateV1,
) -> Zeroizing<PluginInvocationV1> {
    let mut invocation = Zeroizing::new(invocation);
    // The consumed State owns the replaced slot and clears it on drop. The
    // guarded invocation receives the selected allocation without another copy
    // and keeps its cleanup ownership through every drive result.
    std::mem::swap(&mut invocation.prior_state_schema, &mut state.schema);
    std::mem::swap(&mut invocation.prior_state_bytes, &mut state.bytes);
    invocation
}

impl Driver for CommunityDriverV1 {
    fn step(
        &mut self,
        timeline: TimelineId,
        observations: ObservationView<'_>,
    ) -> Result<StepOutput, RuntimeError> {
        // A step left unresolved cannot be committed any more: drop its state.
        // A quarantined Driver is refused below, outside `record_failure`: that
        // refusal is not this pass's failure (`pass_failure()` stays `None`), so
        // the host seam reports such a member as not run.
        self.staged = None;
        self.shared.discard();
        self.ensure_available()?;
        self.invoke(timeline, &observations).map_err(|error| {
            self.shared.record_failure(error);
            RuntimeError::from(error)
        })
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn tick_interval(&self) -> Duration {
        self.tick_interval
    }

    fn subscriptions(&self) -> &[ProjectionKey] {
        &self.subscriptions
    }

    fn commit_step(&mut self) {
        if let Some(state) = self.staged.take() {
            self.shared.commit(state);
        }
    }

    fn abort_step(&mut self) {
        self.staged = None;
        self.shared.discard();
    }

    fn model_closure(&self) -> Option<pos_runtime::ModelClosureV1> {
        None
    }
}

/// # Errors
/// Returns `IncompatibleImplementation` if the pin is not a governed community plugin,
/// or the registry registration and profile-composition errors.
pub fn register_community_driver(
    registry: &mut PluginRegistry,
    plugin: &dyn Plugin,
    pin: PluginPinV1,
    driver: CommunityDriverV1,
) -> Result<(), RuntimeError> {
    require_community_pin(plugin.id(), &pin)?;
    registry
        .register_pinned_generated(
            plugin,
            PluginRegistrationV1::new(pin, PluginAvailabilityV1::Available),
            None,
            Some(Box::new(driver)),
        )
        .and_then(|()| {
            registry.compose_scheduled_profiles(&[(
                plugin.id(),
                ScheduledDriverBindingV1::NonParticipant,
            )])
        })
}

fn require_community_pin(plugin_id: PluginId, pin: &PluginPinV1) -> Result<(), RuntimeError> {
    let field = if pin.implementation_kind() != DomainImplementationKindV1::Plugin {
        Some(PluginPinFieldV1::ImplementationKind)
    } else if pin.isolation() != PluginIsolationV1::GovernedCommunity {
        Some(PluginPinFieldV1::Isolation)
    } else {
        None
    };
    field.map_or(Ok(()), |field| {
        Err(PluginCompositionErrorV1::IncompatibleImplementation { plugin_id, field }.into())
    })
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
