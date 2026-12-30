//! One evidence read in three parts: the checks in the order their refusals
//! are answered, then, with no authority fence held, one store command after
//! another, then the checks again.
//!
//! The answer is built from what the second checks found. The Fork generations
//! and the redaction generation must still be those the reading began under.
//! What only takes the processor runs off the runtime's thread. The whole read
//! has one time budget.

use std::sync::Arc;

use pos_conformance::counterfactual::plan::CounterfactualPlanV1;
use pos_core::{EntityId, ErasureHostErrorV1, EventId, ForkGenerationV1, TimelineId};
use pos_runtime::counterfactual::evidence::{
    CounterfactualEvidenceErrorV1, EvidenceReactionV1, ForkEvidenceHostV1, ForkEvidenceReadV1,
};
use pos_runtime::counterfactual::suffix::CounterfactualSuffixErrorV1;
use pos_runtime::{
    CounterfactualHostPortsV1, ErasureExecutionHostV1, ErasureReadSenderV1, PluginRegistry,
    RoomParticipantKindV1, ScenarioRoomDescriptorV1,
};
use serde_json::{json, Value};
use ulid::Ulid;

use super::{
    cursor::{after_reaction, from_entry, BoundV1, CursorV1, PinsV1, ReactionPositionV1},
    fork_failure, frontier_failure, lending_failure,
    provenance::{evidence_digest, generations_digest, ForkLineV1},
    rebuild_failure,
    render::{hex, knowledge_json, page_of, reaction_json, resource_json, FixedV1},
    values_failure, EvidenceErrorV1, EvidenceSettingsV1,
};
use crate::{
    counterfactual_routes::{acting, bound_to_gate, CounterfactualErrorV1},
    decision_preview::{route::availability_json, DecisionPreviewStateV1, DecisionPreviewV1},
    executor::{
        counterfactual::{
            admission::InstalledAdmissionV1,
            claim_records::ClaimRefV1,
            commit::{CommitErrorV1, GatewayInterventionValuesV1},
            plan_rebuild::evidence_plan::{evidence_frontier, evidence_member_plan},
            read_models::{
                ensemble_preview, locate_claim, read_ensemble_evidence, room_error, weakest,
                CounterfactualReadErrorV1, CounterfactualReadQueryV1, CounterfactualResourceV1,
                EnsembleEvidenceReadV1, EnsembleViewV1, LifecycleV1,
            },
            records::{ClaimRecordV1, CounterfactualKindV1, RequestedClaimV1},
        },
        decision_preview::{read_preview, PreviewReadV1},
        scenario_room::{bound_revision, RoomStoreErrorV1},
    },
    mode_profile::GatewayModeProfileIdV1,
    operation::GatewayOperationPermitV1,
    simulated_action::LastSimulatedActionV1,
    Gateway, GatewayError, GatewayOperationV1,
};

/// The most bytes a cursor has.
const CURSOR_BYTES: usize = 512;

/// What a caller asks one page of evidence of.
#[derive(Debug)]
pub(super) struct EvidenceRequestV1 {
    /// The preview.
    pub(super) preview_id: EventId,
    /// The ensemble whose Forks to read.
    pub(super) ensemble_id: Option<Ulid>,
    /// The reaction cursor.
    pub(super) after: Option<CursorV1<ReactionPositionV1>>,
    /// The knowledge cursor.
    pub(super) from: Option<CursorV1<usize>>,
}

/// Who reads.
#[derive(Clone, Copy)]
struct ReaderV1 {
    principal_id: [u8; 16],
    actor: EntityId,
}

impl ReaderV1 {
    fn of(permit: &GatewayOperationPermitV1) -> Result<Self, EvidenceErrorV1> {
        acting(permit)
            .map(|of| Self {
                principal_id: of.principal_id,
                actor: of.actor,
            })
            .map_err(EvidenceErrorV1::from)
    }

    const fn query(self, claim_event_id: Ulid) -> CounterfactualReadQueryV1 {
        CounterfactualReadQueryV1 {
            claim_event_id,
            principal_id: Ulid::from_bytes(self.principal_id),
            actor: self.actor.inner(),
        }
    }
}

/// One Fork whose reactions and knowledge are read.
#[derive(Clone, Copy)]
struct ForkAtV1 {
    ordinal: u8,
    timeline: TimelineId,
    generation: u64,
}

impl ForkAtV1 {
    const fn position(self, seq: u64) -> ReactionPositionV1 {
        ReactionPositionV1 {
            fork: self.ordinal,
            seq,
        }
    }
}

/// What one ensemble's Forks are read with, once this server can check them.
struct CheckedV1 {
    /// The installed Plugin composition digest.
    composition: [u8; 32],
    /// Every complete Fork with the plan it committed under.
    forks: Vec<(ForkAtV1, CounterfactualPlanV1)>,
}

/// What this server's installation says of what one read lists.
#[derive(Clone, Copy)]
struct ProfileCheckV1 {
    /// Whether the EPF1 the resource names is installed.
    installed: bool,
    /// Whether this server can check what the resource lists.
    checkable: bool,
}

/// What the Forks of an ensemble give one read, and `None` in place of the
/// page when the reader may not read their Events.
type ForksPartV1 = (ProfileCheckV1, Option<ForksReadV1>);

/// What the reads of one ensemble's Forks share.
struct ForkRunV1 {
    composition: [u8; 32],
    values: GatewayInterventionValuesV1,
    registry: Arc<PluginRegistry>,
}

/// The reader of one Fork.
type ReaderStateV1 = ForkEvidenceReadV1<'static>;

/// One bounded read of a Fork.
type StepV1 = fn(
    &mut ReaderStateV1,
    &dyn CounterfactualHostPortsV1,
) -> Result<bool, CounterfactualEvidenceErrorV1>;

fn event_step(
    reader: &mut ReaderStateV1,
    ports: &dyn CounterfactualHostPortsV1,
) -> Result<bool, CounterfactualEvidenceErrorV1> {
    reader.step_events(ports)
}

fn node_step(
    reader: &mut ReaderStateV1,
    ports: &dyn CounterfactualHostPortsV1,
) -> Result<bool, CounterfactualEvidenceErrorV1> {
    reader.step(ports)
}

/// One Fork whose reader has read what its page needs.
struct SteppedForkV1 {
    fork: ForkAtV1,
    reader: ReaderStateV1,
    /// Whether the page lists its reactions, so its dependency nodes were read.
    listing: bool,
}

/// What the Forks give one answer.
#[derive(Default)]
struct ForksReadV1 {
    /// Every reaction after the cursor of the one Fork this page reads.
    reactions: Vec<(ForkAtV1, EvidenceReactionV1)>,
    /// Whether a later Fork has reactions too.
    more: bool,
    /// Every knowledge entry.
    knowledge: Vec<Value>,
    /// The members withheld, each with its reason.
    withheld: Vec<(&'static str, &'static str)>,
}

impl ForksReadV1 {
    /// Neither reactions nor knowledge, both for `reason`.
    fn withholding(reason: &'static str) -> Self {
        Self {
            withheld: vec![("/reactions", reason), ("/knowledge", reason)],
            ..Self::default()
        }
    }

    /// What a read without an ensemble withholds.
    fn preview_only(preview: &DecisionPreviewV1) -> Self {
        Self {
            withheld: erased(preview)
                .then_some(("/reactions", "deleted"))
                .into_iter()
                .collect(),
            ..Self::default()
        }
    }
}

/// Whether an input or the factual Timeline of `preview` was erased.
const fn erased(preview: &DecisionPreviewV1) -> bool {
    matches!(preview.state, DecisionPreviewStateV1::Degraded { .. })
        || matches!(preview.actions.last_action, LastSimulatedActionV1::Deleted)
}

/// The claim this server's installed profile allows.
const fn server_claim(checkable: bool) -> RequestedClaimV1 {
    if checkable {
        RequestedClaimV1::Exact
    } else {
        RequestedClaimV1::IncompatibleProfile
    }
}

/// Refuse a cursor of `request` that was made under other pins than `pins`.
fn cursors_still(request: &EvidenceRequestV1, pins: &PinsV1) -> Result<(), EvidenceErrorV1> {
    let after = request.after.as_ref().map(|cursor| &cursor.pins);
    let from = request.from.as_ref().map(|cursor| &cursor.pins);
    after
        .into_iter()
        .chain(from)
        .try_for_each(|made| made.still(pins))
}

fn lent<T>(
    host: &mut ErasureExecutionHostV1,
    fork: TimelineId,
    read: impl FnOnce(&dyn CounterfactualHostPortsV1) -> Result<T, CounterfactualEvidenceErrorV1>,
) -> Result<T, EvidenceErrorV1> {
    host.command_sender()
        .and_then(|mut commands| commands.with_counterfactual_store(fork, |ports| read(ports)))
        .map_err(lending_failure)?
        .map_err(fork_failure)
}

/// Refuse a Fork of `read` that the store holds at another generation than
/// its result records.
fn forks_still(
    host: &mut ErasureExecutionHostV1,
    read: &EnsembleEvidenceReadV1,
) -> Result<(), EvidenceErrorV1> {
    read.view
        .forks
        .iter()
        .filter_map(|fork| fork.member.timeline_id.zip(fork.member.fork_generation))
        .try_for_each(|(timeline, generation)| {
            let timeline = TimelineId::from_ulid(timeline);
            let current = lent(host, timeline, |ports| {
                ports
                    .current_fork_generation(timeline)
                    .map_err(CounterfactualSuffixErrorV1::Store)
                    .map_err(CounterfactualEvidenceErrorV1::Read)
            })?;
            (current.generation == generation)
                .then_some(())
                .ok_or(EvidenceErrorV1::ForkChanged)
        })
}

/// Refuse a preview that has no committed result.
const fn committed(state: &DecisionPreviewStateV1) -> Result<(), EvidenceErrorV1> {
    match state {
        DecisionPreviewStateV1::Admitted => {
            Err(EvidenceErrorV1::PreviewNotReady { retryable: true })
        }
        DecisionPreviewStateV1::Failed { .. } => {
            Err(EvidenceErrorV1::PreviewNotReady { retryable: false })
        }
        DecisionPreviewStateV1::Committed { .. } | DecisionPreviewStateV1::Degraded { .. } => {
            Ok(())
        }
    }
}

/// Refuse an ensemble with a running Fork, and then one with no complete Fork.
fn ended(view: &EnsembleViewV1) -> Result<(), EvidenceErrorV1> {
    let any = |state: LifecycleV1| view.forks.iter().any(|fork| fork.member.state == state);
    if any(LifecycleV1::Admitted) || any(LifecycleV1::Forking) {
        Err(EvidenceErrorV1::Incomplete { retryable: true })
    } else if any(LifecycleV1::Complete) {
        Ok(())
    } else {
        Err(EvidenceErrorV1::Incomplete { retryable: false })
    }
}

/// The redaction generation of the read sender's store.
fn redaction_generation(reads: &mut ErasureReadSenderV1<'_>) -> Result<u64, ErasureHostErrorV1> {
    reads.export_redaction_generation()
}

/// What the digests cover of each Fork.
fn fork_lines(read: &EnsembleEvidenceReadV1) -> Vec<ForkLineV1> {
    read.view
        .forks
        .iter()
        .zip(&read.forks)
        .map(|(fork, (_, result))| ForkLineV1 {
            state: fork.member.state.as_str(),
            fork_generation: fork.member.fork_generation,
            result: *result,
        })
        .collect()
}

/// The `forks` member.
fn forks_json(read: &EnsembleEvidenceReadV1, checkable: bool) -> Vec<Value> {
    read.view
        .forks
        .iter()
        .zip(&read.forks)
        .map(|(fork, (claim, _))| {
            json!({
                "fork_ordinal": fork.condition_index,
                "fork_generation": fork.member.fork_generation,
                "state": fork.member.state.as_str(),
                "replay_claim": weakest([*claim, server_claim(checkable)]).as_str(),
                "included": fork.member.state == LifecycleV1::Complete,
            })
        })
        .collect()
}

/// The complete Forks, in ordinal order. A result that says complete names its
/// Fork and generation, or is not read at all.
fn included_forks(view: &EnsembleViewV1) -> Vec<ForkAtV1> {
    view.forks
        .iter()
        .filter(|fork| fork.member.state == LifecycleV1::Complete)
        .filter_map(|fork| {
            fork.member
                .timeline_id
                .zip(fork.member.fork_generation)
                .map(|(timeline, generation)| ForkAtV1 {
                    ordinal: fork.condition_index,
                    timeline: TimelineId::from_ulid(timeline),
                    generation,
                })
        })
        .collect()
}

/// What one stepped Fork gives the page.
struct ForkPartV1 {
    /// Its reactions after the cursor, when its dependency nodes were read.
    reactions: Vec<(ForkAtV1, EvidenceReactionV1)>,
    /// Its knowledge entries, or `None` when they cannot be listed.
    knowledge: Option<Vec<Value>>,
}

/// What one stepped Fork gives: its knowledge entries for the `society` and,
/// when it is listed, its reactions after `start`.
fn fork_part(
    run: &ForkRunV1,
    stepped: SteppedForkV1,
    start: ReactionPositionV1,
    society: Option<EntityId>,
) -> Result<ForkPartV1, EvidenceErrorV1> {
    let SteppedForkV1 {
        fork,
        reader,
        listing,
    } = stepped;
    let read = if listing {
        finished(run, reader, ForkEvidenceReadV1::finish)
            .map(|evidence| (evidence.reactions, evidence.knowledge))
    } else {
        finished(run, reader, ForkEvidenceReadV1::finish_knowledge)
            .map(|knowledge| (Vec::new(), knowledge))
    };
    read.map(|(reactions, entries)| ForkPartV1 {
        reactions: reactions
            .into_iter()
            .filter(|reaction| fork.position(reaction.seq.as_u64()) > start)
            .map(|reaction| (fork, reaction))
            .collect(),
        knowledge: society.zip(entries).and_then(|(entity, mut entries)| {
            knowledge_json(fork.ordinal, &entity.to_string(), &mut entries)
        }),
    })
}

/// What the stepped `forks` give the page after `start`, with `more` when a
/// Fork after the listed one has reactions.
fn gathered(
    run: &ForkRunV1,
    forks: Vec<SteppedForkV1>,
    more: bool,
    start: ReactionPositionV1,
    society: Option<EntityId>,
) -> Result<ForksReadV1, EvidenceErrorV1> {
    let parts = forks
        .into_iter()
        .map(|stepped| fork_part(run, stepped, start, society))
        .collect::<Result<Vec<_>, _>>();
    parts.map(|parts| {
        let (reactions, knowledge): (Vec<_>, Vec<_>) = parts
            .into_iter()
            .map(|part| (part.reactions, part.knowledge))
            .unzip();
        // `None` once a Fork has knowledge that cannot be listed.
        let knowledge = knowledge.into_iter().collect::<Option<Vec<_>>>();
        ForksReadV1 {
            reactions: reactions.into_iter().flatten().collect(),
            more,
            withheld: knowledge
                .is_none()
                .then_some(("/knowledge", "unavailable"))
                .into_iter()
                .collect(),
            knowledge: knowledge.into_iter().flatten().flatten().collect(),
        }
    })
}

/// Run `work` of one read, which only takes the processor, off the runtime's
/// thread.
async fn off_runtime<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, EvidenceErrorV1> + Send + 'static,
) -> Result<T, EvidenceErrorV1> {
    let ran = tokio::task::spawn_blocking(work).await;
    ran.unwrap_or(Err(UNFINISHED))
}

/// What a read answers when its blocking work did not finish.
const UNFINISHED: EvidenceErrorV1 = EvidenceErrorV1::Refused(CounterfactualErrorV1::Unavailable);

/// The room's one society participant, if it has exactly one.
pub(super) fn society_of(room: &ScenarioRoomDescriptorV1) -> Option<EntityId> {
    let mut societies = room
        .input()
        .participants
        .iter()
        .filter(|participant| participant.kind == RoomParticipantKindV1::Society)
        .map(|participant| participant.entity_id);
    societies.next().xor(societies.next())
}

/// The `authorization` member: the preview's consent, then the ensemble's two,
/// each named once.
fn authorization_json(consent_ref: EntityId, ensemble: Option<&ClaimRecordV1>) -> Vec<Value> {
    let preview = json!({"subject": "preview", "consent_refs": [consent_ref.to_string()]});
    let ensemble = ensemble.map(|record| {
        let mut refs = vec![
            record.consent_refs.room.to_string(),
            record.consent_refs.grant.to_string(),
        ];
        refs.dedup();
        json!({"subject": "ensemble", "consent_refs": refs})
    });
    std::iter::once(preview).chain(ensemble).collect()
}

fn mode_json(profile: GatewayModeProfileIdV1, digest: [u8; 32], binding_epoch: u64) -> Value {
    json!({
        "profile_kind": "gateway-mode-v1",
        "mode_profile_id": profile.as_str(),
        "mode": profile.mode(),
        "mode_profile_digest": hex(digest),
        "binding_epoch": binding_epoch,
    })
}

fn installed_json(profile_id: &str, digest: [u8; 32]) -> Value {
    json!({
        "profile_kind": "epf1",
        "state": "installed",
        "profile_id": profile_id,
        "profile_digest": hex(digest),
    })
}

/// The pieces of one answer that are known once every check passed.
struct AnswerV1 {
    preview: DecisionPreviewV1,
    consent_ref: EntityId,
    ensemble: Option<EnsembleEvidenceReadV1>,
    bound: Option<BoundV1>,
    pins: PinsV1,
    profile: ProfileCheckV1,
    /// The bound room, none for a room whose content is gone.
    room: Option<ScenarioRoomDescriptorV1>,
    /// The Plugin registry installed now.
    registry: Arc<PluginRegistry>,
}

/// The permit of an admitted read, its reader, preview and ensemble query.
type AdmittedReadV1 = (
    GatewayOperationPermitV1,
    ReaderV1,
    PreviewReadV1,
    Option<CounterfactualReadQueryV1>,
);

/// What one round of checks found, with the permit it was made under.
struct AdmittedV1 {
    permit: GatewayOperationPermitV1,
    reader: ReaderV1,
    consent_ref: EntityId,
    view: DecisionPreviewV1,
    pins: PinsV1,
    ensemble: Option<EnsembleEvidenceReadV1>,
}

impl Gateway {
    /// Read one page of the evidence `request` names under the permit of the
    /// actor's `preview-evidence.read` decision.
    ///
    /// # Errors
    /// The [`EvidenceErrorV1`] of the first check or read that fails.
    pub(super) async fn preview_evidence(
        &self,
        permit: GatewayOperationPermitV1,
        request: EvidenceRequestV1,
    ) -> Result<Value, EvidenceErrorV1> {
        let budget = self.counterfactual.evidence.budget;
        let page = Box::pin(self.evidence_page(permit, &request));
        tokio::time::timeout(budget, page)
            .await
            .unwrap_or(Err(EvidenceErrorV1::Budget(budget)))
    }

    /// [`Self::preview_evidence`] without its time budget.
    async fn evidence_page(
        &self,
        permit: GatewayOperationPermitV1,
        request: &EvidenceRequestV1,
    ) -> Result<Value, EvidenceErrorV1> {
        let settings = self.counterfactual.evidence.clone();
        let AdmittedV1 {
            permit,
            reader,
            view,
            pins,
            ensemble,
            ..
        } = self.admitted(permit, request).await?;
        cursors_still(request, &pins)?;
        let covered = self.covers_forks(&permit, ensemble.as_ref());
        // Nothing is fenced from here until the checks are made again.
        drop(permit);
        let room = self.bound_room(&view, ensemble.is_some()).await?;
        let (profile, read) = match &ensemble {
            Some(ensemble) => {
                let society = room.as_ref().and_then(society_of);
                let part = self.forks_part(ensemble, covered, request, society, &settings);
                Box::pin(part).await?
            }
            None => (self.preview_profile(&view).await?, None),
        };

        let operation = GatewayOperationV1::READ_PREVIEW_EVIDENCE;
        let permit = self
            .authorize_operation(operation, Some(reader.actor), None, None)
            .await?;
        let AdmittedV1 {
            permit,
            consent_ref,
            view,
            pins: now,
            ensemble,
            ..
        } = self.admitted(permit, request).await?;
        pins.still(&now)?;
        let covered = self.covers_forks(&permit, ensemble.as_ref());
        drop(permit);
        let read = request.ensemble_id.map_or_else(
            || ForksReadV1::preview_only(&view),
            |_| {
                let read = read.filter(|_| covered);
                read.unwrap_or_else(|| ForksReadV1::withholding("unauthorized"))
            },
        );
        let answer = AnswerV1 {
            preview: view,
            consent_ref,
            ensemble,
            bound: request.ensemble_id.map(|ensemble_id| BoundV1 {
                preview_id: request.preview_id,
                ensemble_id,
            }),
            pins: now,
            profile,
            room,
            registry: self.installed_registry(),
        };
        let start = request.from.as_ref().map_or(0, |cursor| cursor.start);
        off_runtime(move || {
            let body = repeated_json(&answer);
            Ok(paged(body, &answer, read, start, &settings))
        })
        .await
    }

    /// What the installed profiles say of a read without an ensemble, which
    /// lists nothing to check beyond the preview's EPF1.
    async fn preview_profile(
        &self,
        preview: &DecisionPreviewV1,
    ) -> Result<ProfileCheckV1, EvidenceErrorV1> {
        let claim = &preview.claim;
        let read = self.trusted_profile(claim.request.profile_id.clone());
        let installed = read
            .await
            .map_err(|_| UNFINISHED)?
            .is_some_and(|(_, digest, ..)| digest == claim.profile_digest);
        Ok(ProfileCheckV1 {
            installed,
            checkable: installed,
        })
    }

    /// What the Forks of `ensemble` give one read: what the installation says
    /// of its claim and, when `covered`, the page after the cursor.
    async fn forks_part(
        &self,
        ensemble: &EnsembleEvidenceReadV1,
        covered: bool,
        request: &EvidenceRequestV1,
        society: Option<EntityId>,
        settings: &EvidenceSettingsV1,
    ) -> Result<ForksPartV1, EvidenceErrorV1> {
        let (profile, checked) = self.checked_claim(ensemble).await?;
        if !covered {
            return Ok((profile, None));
        }
        let after = request.after.as_ref();
        let start = after.map(|cursor| cursor.start).unwrap_or_default();
        let read = self.forks_read(ensemble, checked, settings, start, society);
        Ok((profile, Some(read.await?)))
    }

    /// Make every check of `request` under `permit`: grants, ownership,
    /// erasure and consent, a committed preview and an ensemble that ended.
    async fn admitted(
        &self,
        permit: GatewayOperationPermitV1,
        request: &EvidenceRequestV1,
    ) -> Result<AdmittedV1, EvidenceErrorV1> {
        let (permit, reader, preview, query) = self.admitted_read(permit, request).await?;
        let view = preview.view?;
        committed(&view.state)?;
        let (pins, ensemble) = self.pinned(query).await?;
        ensemble.as_ref().map_or(Ok(()), |read| ended(&read.view))?;
        Ok(AdmittedV1 {
            permit,
            reader,
            consent_ref: preview.consent_ref,
            view,
            pins,
            ensemble,
        })
    }

    /// Whether the permit's actor may also read the Events of every Fork whose
    /// reactions the read lists.
    fn covers_forks(
        &self,
        permit: &GatewayOperationPermitV1,
        ensemble: Option<&EnsembleEvidenceReadV1>,
    ) -> bool {
        let authorization = self.authorization.as_deref();
        ensemble
            .into_iter()
            .flat_map(|read| &read.view.forks)
            .filter(|fork| fork.member.state == LifecycleV1::Complete)
            .filter_map(|fork| fork.member.timeline_id)
            .all(|timeline| {
                let timeline = TimelineId::from_ulid(timeline);
                permit.covers_event_reads(authorization, timeline)
            })
    }

    /// `permit` once every grant, ownership and consent check of `request`
    /// holds, with the preview and the query of its ensemble.
    async fn admitted_read(
        &self,
        permit: GatewayOperationPermitV1,
        request: &EvidenceRequestV1,
    ) -> Result<AdmittedReadV1, EvidenceErrorV1> {
        let permit = self.ensemble_permit(permit, request.ensemble_id).await?;
        self.consented_read(permit, request).await
    }

    /// `permit` once its actor owns what `request` names and every consent
    /// of it holds.
    async fn consented_read(
        &self,
        permit: GatewayOperationPermitV1,
        request: &EvidenceRequestV1,
    ) -> Result<AdmittedReadV1, EvidenceErrorV1> {
        let reader = ReaderV1::of(&permit)?;
        let preview = self.owned_preview(request.preview_id, reader).await?;
        let query = request.ensemble_id.map(|id| reader.query(id));
        let claimed = self.claimed_ensemble(request.preview_id, query).await?;
        let consent_ref = preview.consent_ref;
        let permit = match &claimed {
            Some(record) => {
                let permit = self.preview_consent(permit, consent_ref).await?;
                self.claim_consents(permit, record).await?
            }
            None => self.preview_consent(permit, consent_ref).await?,
        };
        Ok((permit, reader, preview, query))
    }

    /// `permit` once its actor may also read the ensemble the request names.
    async fn ensemble_permit(
        &self,
        permit: GatewayOperationPermitV1,
        ensemble_id: Option<Ulid>,
    ) -> Result<GatewayOperationPermitV1, EvidenceErrorV1> {
        match ensemble_id {
            Some(_) => Ok(self
                .also_authorized(permit, GatewayOperationV1::READ_ENSEMBLE)
                .await?),
            None => Ok(permit),
        }
    }

    /// Run one evidence store operation on the store worker.
    async fn evidence_command<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut ErasureExecutionHostV1) -> Result<T, EvidenceErrorV1>
            + Send
            + 'static,
    ) -> Result<T, EvidenceErrorV1> {
        let ran = self.store.run_on_host(operation).await;
        #[cfg(test)]
        self.counterfactual.evidence.between_commands().await;
        ran.map_err(|error| EvidenceErrorV1::from(GatewayError::from(error)))
            .and_then(|ran| {
                ran.unwrap_or(Err(EvidenceErrorV1::Refused(
                    CounterfactualErrorV1::Unavailable,
                )))
            })
    }

    /// The reader's own preview.
    async fn owned_preview(
        &self,
        preview_id: EventId,
        reader: ReaderV1,
    ) -> Result<PreviewReadV1, EvidenceErrorV1> {
        let ReaderV1 {
            principal_id,
            actor,
        } = reader;
        self.evidence_command(move |host| {
            read_preview(host, preview_id, principal_id, actor).map_err(EvidenceErrorV1::from)
        })
        .await
    }

    /// The claim of the ensemble the request names, when it is the reader's
    /// own, of this preview and not erased.
    async fn claimed_ensemble(
        &self,
        preview_id: EventId,
        query: Option<CounterfactualReadQueryV1>,
    ) -> Result<Option<ClaimRecordV1>, EvidenceErrorV1> {
        let Some(query) = query else {
            return Ok(None);
        };
        let state = self.counterfactual.clone();
        self.evidence_command(move |host| {
            let named = ensemble_preview(host, query)?;
            if named != preview_id.inner() {
                return Err(CounterfactualReadErrorV1::NotFound.into());
            }
            let record = state.read_timelines(|timelines| {
                locate_claim(host, timelines, CounterfactualKindV1::Ensemble, query)
            })?;
            Ok(Some(record))
        })
        .await
    }

    /// The redaction generation and, with an ensemble, its Forks, each still
    /// at its recorded generation, with the pins they give.
    async fn pinned(
        &self,
        query: Option<CounterfactualReadQueryV1>,
    ) -> Result<(PinsV1, Option<EnsembleEvidenceReadV1>), EvidenceErrorV1> {
        let state = self.counterfactual.clone();
        self.evidence_command(move |host| {
            let redaction = host
                .read_fenced(redaction_generation)
                .map_err(CommitErrorV1::from)
                .map_err(CounterfactualReadErrorV1::from)?;
            let ensemble = query
                .map(|query| {
                    state.read_timelines(|timelines| read_ensemble_evidence(host, timelines, query))
                })
                .transpose()?;
            ensemble
                .as_ref()
                .map_or(Ok(()), |read| forks_still(host, read))?;
            let lines = ensemble.as_ref().map(fork_lines).unwrap_or_default();
            let pins = PinsV1 {
                forks: generations_digest(&lines),
                redaction,
            };
            Ok((pins, ensemble))
        })
        .await
    }

    /// The room revision the preview is bound to. A room whose content is
    /// gone is none for a read of the preview alone, and ends a read with an
    /// ensemble as deleted.
    async fn bound_room(
        &self,
        preview: &DecisionPreviewV1,
        with_ensemble: bool,
    ) -> Result<Option<ScenarioRoomDescriptorV1>, EvidenceErrorV1> {
        let room = preview.claim.request.scenario_room.clone();
        self.evidence_command(move |host| {
            let read = bound_revision::<RoomStoreErrorV1>(
                host,
                EntityId::from_ulid(room.id),
                room.revision.get(),
                room.digest,
            );
            match read {
                Err(RoomStoreErrorV1::Deleted) if !with_ensemble => Ok(None),
                read => read.map(Some).map_err(|error| room_error(error).into()),
            }
        })
        .await
    }

    /// The Plugin registry installed now.
    fn installed_registry(&self) -> Arc<PluginRegistry> {
        self.counterfactual
            .evidence
            .registry
            .clone()
            .unwrap_or_else(|| Arc::clone(&self.action_registry))
    }

    /// What the installation says of the claim of `ensemble`, and what its
    /// Forks are read with when the EPF1 is still the claim's and the host's
    /// bindings still derive the plan of every complete Fork.
    async fn checked_claim(
        &self,
        ensemble: &EnsembleEvidenceReadV1,
    ) -> Result<(ProfileCheckV1, Option<CheckedV1>), EvidenceErrorV1> {
        let claim = &ensemble.view.resource.claim;
        // The claim's EPF1 is installed while the host has admission inputs for
        // its profile and the trust policy admits it.
        let trusted = self
            .trusted_admission(claim.profile_id.clone())
            .await
            .map_err(|_| UNFINISHED)?
            .filter(|(_, (_, digest, ..))| *digest == claim.profile_digest);
        let installed = trusted.is_some();
        let checked = match trusted.and_then(|(inputs, read)| bound_to_gate(inputs, read)) {
            Some(bound) => self.checked_forks(ensemble, bound).await?,
            None => None,
        };
        let profile = ProfileCheckV1 {
            installed,
            checkable: checked.is_some(),
        };
        Ok((profile, checked))
    }

    /// The complete Forks of `ensemble` with their plans, unless `installed`
    /// derives another plan for one of them.
    async fn checked_forks(
        &self,
        ensemble: &EnsembleEvidenceReadV1,
        installed: InstalledAdmissionV1,
    ) -> Result<Option<CheckedV1>, EvidenceErrorV1> {
        let claim_event_id = ensemble.view.resource.claim_event_id;
        let entity = ensemble.entity;
        let record = ensemble.view.resource.claim.clone();
        let forks = included_forks(&ensemble.view);
        self.evidence_command(move |host| {
            let claim = ClaimRefV1 {
                claim_event_id,
                entity,
                record: &record,
            };
            let composition = installed.bindings.plugin_composition_digest;
            forks
                .into_iter()
                .map(|fork| {
                    let at = ForkGenerationV1 {
                        fork: fork.timeline,
                        generation: fork.generation,
                    };
                    evidence_frontier(host, claim, at)
                        .map_err(frontier_failure)
                        .and_then(|frontier| {
                            evidence_member_plan(host, claim, fork.ordinal, &frontier, &installed)
                                .map_err(rebuild_failure)
                        })
                        .map(|plan| plan.map(|plan| (fork, plan)))
                })
                .collect::<Result<Option<Vec<_>>, _>>()
                .map(|forks| forks.map(|forks| CheckedV1 { composition, forks }))
        })
        .await
    }

    /// What the complete Forks of `ensemble` give the page after `start`.
    async fn forks_read(
        &self,
        ensemble: &EnsembleEvidenceReadV1,
        checked: Option<CheckedV1>,
        settings: &EvidenceSettingsV1,
        start: ReactionPositionV1,
        society: Option<EntityId>,
    ) -> Result<ForksReadV1, EvidenceErrorV1> {
        let Some(CheckedV1 { composition, forks }) = checked else {
            return Ok(ForksReadV1::withholding("unavailable"));
        };
        let entity = ensemble.entity;
        let record = ensemble.view.resource.claim.clone();
        let values = self
            .evidence_command(move |host| {
                GatewayInterventionValuesV1::load(host, entity, &record).map_err(values_failure)
            })
            .await?;
        let run = ForkRunV1 {
            composition,
            values,
            registry: self.installed_registry(),
        };
        let limit = settings.declared_input_limit;
        let read = self.read_forks(run, forks, limit, start, society).await;
        read
    }

    /// Read every Fork's Events, and the dependency nodes of the first one that
    /// has a reaction after `start`, then assemble what they give.
    async fn read_forks(
        &self,
        run: ForkRunV1,
        forks: Vec<(ForkAtV1, CounterfactualPlanV1)>,
        limit: usize,
        start: ReactionPositionV1,
        society: Option<EntityId>,
    ) -> Result<ForksReadV1, EvidenceErrorV1> {
        let mut stepped = Vec::new();
        // Whether a Fork is already listed, and whether a later one has more.
        let (mut listed, mut more) = (false, false);
        for (fork, plan) in forks {
            let reader = self.begin_fork(fork, plan, limit).await?;
            let reader = self.stepped(fork.timeline, reader, event_step).await?;
            let open = reader
                .reaction_seqs()
                .any(|seq| fork.position(seq.as_u64()) > start);
            let listing = open && !listed;
            let reader = if listing {
                self.stepped(fork.timeline, reader, node_step).await?
            } else {
                reader
            };
            more = more || (open && !listing);
            listed = listed || open;
            stepped.push(SteppedForkV1 {
                fork,
                reader,
                listing,
            });
        }
        off_runtime(move || gathered(&run, stepped, more, start, society)).await
    }

    /// The reader of `fork`, which committed under `plan`.
    async fn begin_fork(
        &self,
        fork: ForkAtV1,
        plan: CounterfactualPlanV1,
        limit: usize,
    ) -> Result<ReaderStateV1, EvidenceErrorV1> {
        self.evidence_command(move |host| {
            let at = ForkGenerationV1 {
                fork: fork.timeline,
                generation: fork.generation,
            };
            lent(host, fork.timeline, |ports| {
                ForkEvidenceReadV1::begin_owned(ports, plan, at, limit)
            })
        })
        .await
    }

    /// Step `reader` until `step` says it is done, one store command a time.
    async fn stepped(
        &self,
        fork: TimelineId,
        mut reader: ReaderStateV1,
        step: StepV1,
    ) -> Result<ReaderStateV1, EvidenceErrorV1> {
        loop {
            let (next, done) = self
                .evidence_command(move |host| {
                    let done = lent(host, fork, |ports| step(&mut reader, ports))?;
                    Ok((reader, done))
                })
                .await?;
            reader = next;
            if done {
                return Ok(reader);
            }
        }
    }
}

/// The members of the answer that every page repeats.
fn repeated_json(answer: &AnswerV1) -> Value {
    let preview = &answer.preview;
    let resource = answer
        .ensemble
        .as_ref()
        .map(|ensemble| &ensemble.view.resource);
    let lines = answer.ensemble.as_ref().map(fork_lines).unwrap_or_default();
    let ProfileCheckV1 {
        installed,
        checkable,
    } = answer.profile;
    let (mode_profile, execution_profile) = profiles_json(preview, resource, installed);
    let ensemble_id = answer.bound.map(|bound| bound.ensemble_id);
    let plugins = answer
        .room
        .as_ref()
        .map(|room| answer.registry.scenario_room_plugin_evidence_v1(room))
        .unwrap_or_default();
    resource_json(&FixedV1 {
        preview_id: preview.preview_id.to_string(),
        generation: preview.state.generation(),
        provenance: evidence_digest(
            &preview.provenance_digest,
            ensemble_id.map(|id| (id, lines.as_slice())),
        ),
        mode_profile,
        execution_profile,
        ensemble_id: ensemble_id.map(|id| id.to_string()),
        forks: answer
            .ensemble
            .as_ref()
            .map(|ensemble| forks_json(ensemble, checkable))
            .unwrap_or_default(),
        authorization: authorization_json(
            answer.consent_ref,
            resource.map(|resource| &resource.claim),
        ),
        replay_claim: replay_claim(preview, resource, checkable).as_str(),
        counterfactual_claim: answer
            .ensemble
            .as_ref()
            .map(|ensemble| ensemble.view.counterfactual_claim),
        plugins: &plugins,
    })
}

/// The `replay_claim`: the ensemble's, weakened when an input or the factual
/// Timeline of the preview was erased, or this server cannot check it.
fn replay_claim(
    preview: &DecisionPreviewV1,
    resource: Option<&CounterfactualResourceV1>,
    checkable: bool,
) -> RequestedClaimV1 {
    let own = if erased(preview) {
        RequestedClaimV1::UnverifiableArtifactsMissing
    } else {
        RequestedClaimV1::Exact
    };
    weakest(
        [own, server_claim(checkable)]
            .into_iter()
            .chain(resource.map(|resource| resource.replay_claim)),
    )
}

/// Assemble what `finish` gives of a read Fork.
fn finished<T>(
    run: &ForkRunV1,
    reader: ReaderStateV1,
    finish: fn(ReaderStateV1, &ForkEvidenceHostV1<'_>) -> Result<T, CounterfactualEvidenceErrorV1>,
) -> Result<T, EvidenceErrorV1> {
    let host = ForkEvidenceHostV1 {
        registry: &run.registry,
        plugin_composition_digest: run.composition,
        values: &run.values,
    };
    finish(reader, &host).map_err(fork_failure)
}

/// The `mode_profile` and `execution_profile` members: the ensemble's
/// binding, else the preview's. The EPF1 is reported while it is `installed`.
fn profiles_json(
    preview: &DecisionPreviewV1,
    resource: Option<&CounterfactualResourceV1>,
    installed: bool,
) -> (Value, Value) {
    let (mode, profile_id, digest) = resource.map_or_else(
        || {
            let mode = &preview.mode_profile;
            (
                mode_json(mode.profile, mode.digest, mode.binding_epoch.get()),
                &preview.claim.request.profile_id,
                preview.claim.profile_digest,
            )
        },
        |resource| {
            let mode = &resource.mode_profile;
            (
                mode_json(mode.profile, mode.digest, mode.binding_epoch.get()),
                &resource.claim.profile_id,
                resource.claim.profile_digest,
            )
        },
    );
    let execution = if installed {
        installed_json(profile_id, digest)
    } else {
        json!({"profile_kind": "epf1", "state": "unavailable", "reason": "not-installed"})
    };
    (mode, execution)
}

/// `body` with the page's knowledge from entry `start`, then as many reactions
/// as the rest of the answer holds, and the two cursors.
fn paged(
    mut body: Value,
    answer: &AnswerV1,
    read: ForksReadV1,
    start: usize,
    settings: &EvidenceSettingsV1,
) -> Value {
    let entries = read.knowledge.len();
    let (knowledge, knowledge_size) = page_of(
        read.knowledge.into_iter().skip(start),
        settings.knowledge_entries,
        settings.knowledge_bytes,
    );
    let next_entry = start.saturating_add(knowledge.len());
    let knowledge_next = answer
        .bound
        .filter(|_| next_entry < entries)
        .map(|bound| from_entry(bound, &answer.pins, next_entry));
    let withheld: Vec<Value> = read
        .withheld
        .iter()
        .map(|(member, reason)| json!({"member": member, "reason": reason}))
        .collect();
    body["availability"] = availability_json(&withheld);
    body["knowledge_next_cursor"] = json!(knowledge_next);
    // The reactions fill what the knowledge, the rest of the answer and a
    // cursor leave. Only the rest is written out here to be measured.
    let used = body
        .to_string()
        .len()
        .saturating_add(knowledge_size)
        .saturating_add(CURSOR_BYTES);
    body["knowledge"] = Value::Array(knowledge);
    // Only the reactions of the page, and the one that no longer fits, are
    // turned into JSON.
    let (shown, _) = page_of(
        read.reactions
            .iter()
            .map(|(fork, reaction)| reaction_json(fork.ordinal, fork.timeline, reaction)),
        settings.reactions,
        settings.answer_bytes.saturating_sub(used),
    );
    let more = read.more || shown.len() < read.reactions.len();
    let last = read
        .reactions
        .iter()
        .take(shown.len())
        .next_back()
        .map(|(fork, reaction)| fork.position(reaction.seq.as_u64()));
    let next = answer
        .bound
        .filter(|_| more)
        .zip(last)
        .map(|(bound, last)| after_reaction(bound, &answer.pins, last));
    body["reactions"] = Value::Array(shown);
    body["next_cursor"] = json!(next);
    body
}
