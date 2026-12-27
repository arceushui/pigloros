//! One evidence read: the checks in the order their refusals are answered,
//! then one bounded store command after another.
//!
//! The permit's fence is held until the answer is built, so no revocation
//! commits between the consent check and the answer. The Fork generations and
//! the redaction generation are read again before answering.

use std::{sync::Arc, time::Instant};

use pos_core::{EntityId, ErasureHostErrorV1, EventId, ForkGenerationV1, TimelineId};
use pos_runtime::counterfactual::evidence::{
    CounterfactualEvidenceErrorV1, EvidenceKnowledgeV1, ForkEvidenceHostV1, ForkEvidenceReadV1,
};
use pos_runtime::{
    CounterfactualHostPortsV1, ErasureExecutionHostV1, ErasureReadSenderV1, PluginRegistry,
    RoomParticipantKindV1, ScenarioRoomDescriptorV1,
};
use serde_json::{json, Value};
use ulid::Ulid;

use super::{
    cursor::{after_reaction, from_entry, BoundV1, CursorV1, PinsV1, ReactionPositionV1},
    fork_failure, lending_failure,
    provenance::{evidence_digest, generations_digest, ForkLineV1},
    rebuild_failure,
    render::{hex, knowledge_json, page_of, reaction_json, resource_json, FixedV1},
    values_failure, EvidenceErrorV1, EvidenceSettingsV1,
};
use crate::{
    counterfactual_routes::CounterfactualErrorV1,
    decision_preview::{route::availability_json, DecisionPreviewStateV1, DecisionPreviewV1},
    executor::{
        counterfactual::{
            admission::InstalledAdmissionV1,
            claim_records::ClaimRefV1,
            commit::{CommitErrorV1, GatewayInterventionValuesV1},
            plan_rebuild::evidence_plan::evidence_member_plan,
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
        permit
            .decision()
            .map(|decision| Self {
                principal_id: *decision.principal().principal_id(),
                actor: decision.actor_entity_id(),
            })
            .ok_or_else(|| GatewayError::AuthorizationUnavailable.into())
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

/// What the reads of one ensemble's Forks share.
struct ForkRunV1 {
    claim_event_id: Ulid,
    entity: EntityId,
    record: ClaimRecordV1,
    installed: InstalledAdmissionV1,
    registry: Arc<PluginRegistry>,
    settings: EvidenceSettingsV1,
    started: Instant,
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

/// What the Forks give one answer.
#[derive(Default)]
struct ForksReadV1 {
    /// Every reaction after the cursor of the one Fork this page reads.
    reactions: Vec<(ReactionPositionV1, Value)>,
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

/// Whether the read still has time.
fn in_budget(settings: &EvidenceSettingsV1, started: Instant) -> Result<(), EvidenceErrorV1> {
    settings
        .budget
        .checked_sub(started.elapsed())
        .map(drop)
        .ok_or(EvidenceErrorV1::Budget(settings.budget))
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
fn forks_json(read: &EnsembleEvidenceReadV1) -> Vec<Value> {
    read.view
        .forks
        .iter()
        .zip(&read.forks)
        .map(|(fork, (claim, _))| {
            json!({
                "fork_ordinal": fork.condition_index,
                "fork_generation": fork.member.fork_generation,
                "state": fork.member.state.as_str(),
                "replay_claim": claim.as_str(),
                "included": fork.member.state == LifecycleV1::Complete,
            })
        })
        .collect()
}

/// The complete Forks, in ordinal order.
fn included_forks(view: &EnsembleViewV1) -> Result<Vec<ForkAtV1>, EvidenceErrorV1> {
    view.forks
        .iter()
        .filter(|fork| fork.member.state == LifecycleV1::Complete)
        .map(|fork| {
            fork.member
                .timeline_id
                .zip(fork.member.fork_generation)
                .map(|(timeline, generation)| ForkAtV1 {
                    ordinal: fork.condition_index,
                    timeline: TimelineId::from_ulid(timeline),
                    generation,
                })
                .ok_or_else(|| CounterfactualErrorV1::Internal.into())
        })
        .collect()
}

/// The room's one society participant, if it has exactly one.
fn society_of(room: &ScenarioRoomDescriptorV1) -> Option<EntityId> {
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
struct AnswerV1<'a> {
    preview: &'a DecisionPreviewV1,
    consent_ref: EntityId,
    ensemble: Option<&'a EnsembleEvidenceReadV1>,
    bound: Option<BoundV1>,
    pins: &'a PinsV1,
}

/// The permit of an admitted read, its preview and its ensemble query.
type AdmittedReadV1 = (
    GatewayOperationPermitV1,
    PreviewReadV1,
    Option<CounterfactualReadQueryV1>,
);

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
        let started = Instant::now();
        let settings = self.counterfactual.evidence.clone();
        let (permit, preview, query) = self.admitted_read(permit, &request).await?;
        let view = preview.view?;
        committed(&view.state)?;
        let (pins, ensemble) = self.pinned(query).await?;
        ensemble.as_ref().map_or(Ok(()), |read| ended(&read.view))?;
        let after = request.after.as_ref();
        after.map_or(Ok(()), |cursor| cursor.pins.still(&pins))?;
        let from = request.from.as_ref();
        from.map_or(Ok(()), |cursor| cursor.pins.still(&pins))?;
        let answer = AnswerV1 {
            preview: &view,
            consent_ref: preview.consent_ref,
            ensemble: ensemble.as_ref(),
            bound: request.ensemble_id.map(|ensemble_id| BoundV1 {
                preview_id: request.preview_id,
                ensemble_id,
            }),
            pins: &pins,
        };
        let room = self.bound_room(&view).await?;
        let read = match &ensemble {
            None => ForksReadV1 {
                withheld: (view.actions.last_action == LastSimulatedActionV1::Deleted)
                    .then_some(("/reactions", "deleted"))
                    .into_iter()
                    .collect(),
                ..ForksReadV1::default()
            },
            Some(read) => {
                let start = after.map(|cursor| cursor.start).unwrap_or_default();
                let society = society_of(&room);
                self.forks_read(&permit, read, (settings.clone(), started), start, society)
                    .await?
            }
        };
        drop(permit);
        let (now, _) = self.pinned(query).await?;
        pins.still(&now)?;
        in_budget(&settings, started)?;
        let start = from.map_or(0, |cursor| cursor.start);
        let body = self.repeated_json(&answer, &room);
        Ok(paged(body, &answer, read, start, &settings))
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
        Ok((permit, preview, query))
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
        self.store
            .run_on_host(operation)
            .await
            .map_err(|error| EvidenceErrorV1::from(GatewayError::from(error)))
            .and_then(|ran| ran.unwrap_or_else(|| Err(CounterfactualErrorV1::Unavailable.into())))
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
        let read = self
            .store
            .decision_preview(move |host| read_preview(host, preview_id, principal_id, actor))
            .await
            .map_err(GatewayError::from)?;
        Ok(read?)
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

    /// The redaction generation and, with an ensemble, its Forks, with the
    /// pins they give.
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
            let lines = ensemble.as_ref().map(fork_lines).unwrap_or_default();
            let pins = PinsV1 {
                forks: generations_digest(&lines),
                redaction,
            };
            Ok((pins, ensemble))
        })
        .await
    }

    /// The room revision the preview is bound to.
    async fn bound_room(
        &self,
        preview: &DecisionPreviewV1,
    ) -> Result<ScenarioRoomDescriptorV1, EvidenceErrorV1> {
        let room = preview.claim.request.scenario_room.clone();
        self.evidence_command(move |host| {
            bound_revision::<RoomStoreErrorV1>(
                host,
                EntityId::from_ulid(room.id),
                room.revision.get(),
                room.digest,
            )
            .map_err(|error| room_error(error).into())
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

    /// What the complete Forks of `ensemble` give the page after `start`.
    async fn forks_read(
        &self,
        permit: &GatewayOperationPermitV1,
        ensemble: &EnsembleEvidenceReadV1,
        (settings, started): (EvidenceSettingsV1, Instant),
        start: ReactionPositionV1,
        society: Option<EntityId>,
    ) -> Result<ForksReadV1, EvidenceErrorV1> {
        let forks = included_forks(&ensemble.view)?;
        let authorization = self.authorization.as_deref();
        if !forks
            .iter()
            .all(|fork| permit.covers_event_reads(authorization, fork.timeline))
        {
            return Ok(ForksReadV1::withholding("unauthorized"));
        }
        let record = &ensemble.view.resource.claim;
        let Some(installed) = self.counterfactual.installed(&record.profile_id) else {
            return Ok(ForksReadV1::withholding("unavailable"));
        };
        let run = Arc::new(ForkRunV1 {
            claim_event_id: ensemble.view.resource.claim_event_id,
            entity: ensemble.entity,
            record: record.clone(),
            installed,
            registry: self.installed_registry(),
            settings,
            started,
        });
        let read = self.read_forks(&run, forks, start, society).await?;
        Ok(read)
    }

    /// Read every Fork's Events, and the dependency nodes of the first one that
    /// has a reaction after `start`.
    async fn read_forks(
        &self,
        run: &Arc<ForkRunV1>,
        forks: Vec<ForkAtV1>,
        start: ReactionPositionV1,
        society: Option<EntityId>,
    ) -> Result<ForksReadV1, EvidenceErrorV1> {
        let mut read = ForksReadV1::default();
        let mut knowledge = Some(Vec::new());
        for fork in forks {
            let Some(reader) = self.begin_fork(run, fork).await? else {
                return Ok(ForksReadV1::withholding("unavailable"));
            };
            let reader = self.stepped(run, fork.timeline, reader, event_step).await?;
            let open = reader
                .reaction_seqs()
                .any(|seq| fork.position(seq.as_u64()) > start);
            let entries: Option<Vec<EvidenceKnowledgeV1>> = if open && read.reactions.is_empty() {
                let reader = self.stepped(run, fork.timeline, reader, node_step).await?;
                let evidence = self
                    .finished(run, reader, ForkEvidenceReadV1::finish)
                    .await?;
                read.reactions = evidence
                    .reactions
                    .iter()
                    .map(|reaction| (fork.position(reaction.seq.as_u64()), reaction))
                    .filter(|(position, _)| *position > start)
                    .map(|(position, reaction)| {
                        let json = reaction_json(fork.ordinal, fork.timeline, reaction);
                        (position, json)
                    })
                    .collect();
                evidence.knowledge
            } else {
                read.more |= open;
                self.finished(run, reader, ForkEvidenceReadV1::finish_knowledge)
                    .await?
            };
            let added = society.zip(entries).map(|(entity, mut entries)| {
                knowledge_json(fork.ordinal, &entity.to_string(), &mut entries)
            });
            knowledge = knowledge.zip(added).map(|(mut all, added)| {
                all.extend(added);
                all
            });
        }
        read.withheld
            .extend(knowledge.is_none().then_some(("/knowledge", "unavailable")));
        read.knowledge = knowledge.unwrap_or_default();
        Ok(read)
    }

    /// The reader of `fork`, or `None` when the installed profile is not the
    /// one the Fork ran under.
    async fn begin_fork(
        &self,
        run: &Arc<ForkRunV1>,
        fork: ForkAtV1,
    ) -> Result<Option<ReaderStateV1>, EvidenceErrorV1> {
        let of_run = Arc::clone(run);
        let reader = self
            .evidence_command(move |host| {
                let claim = ClaimRefV1 {
                    claim_event_id: of_run.claim_event_id,
                    entity: of_run.entity,
                    record: &of_run.record,
                };
                let at = ForkGenerationV1 {
                    fork: fork.timeline,
                    generation: fork.generation,
                };
                let plan = evidence_member_plan(host, claim, fork.ordinal, at, &of_run.installed)
                    .map_err(rebuild_failure)?;
                let limit = of_run.settings.declared_input_limit;
                plan.map(|plan| {
                    lent(host, fork.timeline, |ports| {
                        ForkEvidenceReadV1::begin_owned(ports, plan, at, limit)
                    })
                })
                .transpose()
            })
            .await?;
        in_budget(&run.settings, run.started)?;
        Ok(reader)
    }

    /// Step `reader` until `step` says it is done, one store command a time.
    async fn stepped(
        &self,
        run: &ForkRunV1,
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
            in_budget(&run.settings, run.started)?;
            if done {
                return Ok(reader);
            }
        }
    }

    /// Assemble what `finish` gives of a read Fork.
    async fn finished<T: Send + 'static>(
        &self,
        run: &Arc<ForkRunV1>,
        reader: ReaderStateV1,
        finish: fn(
            ReaderStateV1,
            &ForkEvidenceHostV1<'_>,
        ) -> Result<T, CounterfactualEvidenceErrorV1>,
    ) -> Result<T, EvidenceErrorV1> {
        let of_run = Arc::clone(run);
        let finished = self
            .evidence_command(move |host| {
                let values = GatewayInterventionValuesV1::load(host, of_run.entity, &of_run.record)
                    .map_err(values_failure)?;
                let evidence_host = ForkEvidenceHostV1 {
                    registry: &of_run.registry,
                    plugin_composition_digest: of_run.installed.bindings.plugin_composition_digest,
                    values: &values,
                };
                finish(reader, &evidence_host).map_err(fork_failure)
            })
            .await?;
        in_budget(&run.settings, run.started)?;
        Ok(finished)
    }

    /// The `mode_profile` and `execution_profile` members: the ensemble's
    /// binding, else the preview's.
    fn profiles_json(
        &self,
        preview: &DecisionPreviewV1,
        resource: Option<&CounterfactualResourceV1>,
    ) -> (Value, Value) {
        let Some(resource) = resource else {
            let mode = &preview.mode_profile;
            return (
                mode_json(mode.profile, mode.digest, mode.binding_epoch.get()),
                installed_json(
                    &preview.claim.request.profile_id,
                    preview.claim.profile_digest,
                ),
            );
        };
        let mode = &resource.mode_profile;
        let execution = if self.still_installed(&resource.claim) {
            installed_json(&resource.claim.profile_id, resource.claim.profile_digest)
        } else {
            json!({"profile_kind": "epf1", "state": "unavailable", "reason": "not-installed"})
        };
        (
            mode_json(mode.profile, mode.digest, mode.binding_epoch.get()),
            execution,
        )
    }

    /// The members of the answer that every page repeats.
    fn repeated_json(&self, answer: &AnswerV1<'_>, room: &ScenarioRoomDescriptorV1) -> Value {
        let preview = answer.preview;
        let resource = answer.ensemble.map(|ensemble| &ensemble.view.resource);
        let lines = answer.ensemble.map(fork_lines).unwrap_or_default();
        let (mode_profile, execution_profile) = self.profiles_json(preview, resource);
        let ensemble_id = answer.bound.map(|bound| bound.ensemble_id);
        let plugins = self
            .installed_registry()
            .scenario_room_plugin_evidence_v1(room);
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
            forks: answer.ensemble.map(forks_json).unwrap_or_default(),
            authorization: authorization_json(
                answer.consent_ref,
                resource.map(|resource| &resource.claim),
            ),
            replay_claim: replay_claim(preview, resource).as_str(),
            counterfactual_claim: answer
                .ensemble
                .map(|ensemble| ensemble.view.counterfactual_claim),
            plugins: &plugins,
        })
    }
}

/// The `replay_claim`: the ensemble's, weakened when an input or the factual
/// Timeline of the preview was erased.
fn replay_claim(
    preview: &DecisionPreviewV1,
    resource: Option<&CounterfactualResourceV1>,
) -> RequestedClaimV1 {
    let degraded = matches!(preview.state, DecisionPreviewStateV1::Degraded { .. })
        || preview.actions.last_action == LastSimulatedActionV1::Deleted;
    let own = if degraded {
        RequestedClaimV1::UnverifiableArtifactsMissing
    } else {
        RequestedClaimV1::Exact
    };
    weakest(std::iter::once(own).chain(resource.map(|resource| resource.replay_claim)))
}

/// `body` with the page's knowledge from entry `start`, then as many reactions
/// as the rest of the answer holds, and the two cursors.
fn paged(
    mut body: Value,
    answer: &AnswerV1<'_>,
    read: ForksReadV1,
    start: usize,
    settings: &EvidenceSettingsV1,
) -> Value {
    let entries = read.knowledge.len();
    let knowledge = page_of(
        read.knowledge.into_iter().skip(start),
        settings.knowledge_entries,
        settings.knowledge_bytes,
    );
    let next_entry = start.saturating_add(knowledge.len());
    let knowledge_next = answer
        .bound
        .filter(|_| next_entry < entries)
        .map(|bound| from_entry(bound, answer.pins, next_entry));
    let withheld: Vec<Value> = read
        .withheld
        .iter()
        .map(|(member, reason)| json!({"member": member, "reason": reason}))
        .collect();
    body["availability"] = availability_json(&withheld);
    body["knowledge"] = Value::Array(knowledge);
    body["knowledge_next_cursor"] = json!(knowledge_next);
    // The reactions fill what the rest of the answer and a cursor leave.
    let used = body.to_string().len().saturating_add(CURSOR_BYTES);
    let shown = page_of(
        read.reactions.iter().map(|(_, reaction)| reaction.clone()),
        settings.reactions,
        settings.answer_bytes.saturating_sub(used),
    );
    let more = read.more || shown.len() < read.reactions.len();
    let last = read
        .reactions
        .iter()
        .take(shown.len())
        .next_back()
        .map(|(position, _)| *position);
    let next = answer
        .bound
        .filter(|_| more)
        .zip(last)
        .map(|(bound, last)| after_reaction(bound, answer.pins, last));
    body["reactions"] = Value::Array(shown);
    body["next_cursor"] = json!(next);
    body
}
