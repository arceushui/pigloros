//! A whole export request run on one host, step after step, with nothing
//! between its steps.

use std::time::Instant;

use pos_runtime::ErasureExecutionHostV1;

#[cfg(target_os = "linux")]
use super::replay::{export_fold_step, plan_export_fold, ExportFoldProgressV1, ExportFoldV1};
use super::{
    finish_export_member, finish_export_page, finish_new_export, pin_export_member,
    pin_export_page, pin_new_export, AdmittedExportV1, ExportAdmissionV1, ExportBuildV1,
    ExportCommitV1, ExportLimitsV1, ExportMemberReadV1, ExportPageReadV1, ExportPinV1,
    ExportResult, NewExportV1,
};
use crate::subject_export::SubjectExportPageV1;

/// Every build step of `build`.
pub(super) fn built(
    host: &mut ErasureExecutionHostV1,
    mut build: ExportBuildV1,
) -> ExportResult<ExportBuildV1> {
    while !build.step(host)? {
        build.hash_parts();
    }
    build.hash_parts();
    Ok(build)
}

/// Every fold step of a new export.
pub(super) fn folded_new(
    host: &mut ErasureExecutionHostV1,
    mut new: NewExportV1,
) -> ExportResult<NewExportV1> {
    new.drop_release_without_whole_timeline();
    #[cfg(target_os = "linux")]
    if new.release.is_some() {
        let mut fold = plan_export_fold(&mut new)?;
        fold_all(host, &mut fold)?;
        new.folded = Some(fold.into_folded());
    }
    #[cfg(not(target_os = "linux"))]
    let _ = host;
    Ok(new)
}

#[cfg(target_os = "linux")]
pub(super) fn fold_all(
    host: &mut ErasureExecutionHostV1,
    fold: &mut ExportFoldV1,
) -> ExportResult<()> {
    loop {
        let next = fold.next_timeline()?;
        let Some(mut timeline) = next else { break };
        loop {
            let step = export_fold_step(host, &mut timeline, &fold.context())?;
            fold.count(step);
            match step.progress {
                ExportFoldProgressV1::More => {}
                ExportFoldProgressV1::Folded => {
                    let ended = fold.ending(timeline).end()?;
                    fold.add(ended);
                    break;
                }
                ExportFoldProgressV1::Skipped(reason) => {
                    fold.skip(timeline.timeline(), reason);
                    break;
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn commit_subject_export(
    host: &mut ErasureExecutionHostV1,
    commit: &ExportCommitV1,
    admission: &ExportAdmissionV1,
    now: Instant,
) -> ExportResult<AdmittedExportV1> {
    match pin_new_export(host, commit, admission, now)? {
        ExportPinV1::Retried(admitted) => Ok(*admitted),
        ExportPinV1::Build(mut new) => {
            new.build = built(host, new.build)?;
            let new = folded_new(host, *new)?;
            finish_new_export(host, commit, admission, new, now)
        }
    }
}

pub(crate) fn read_subject_export_page(
    host: &mut ErasureExecutionHostV1,
    read: &ExportPageReadV1,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<SubjectExportPageV1> {
    let (stored, build) = pin_export_page(host, read, limits, now)?;
    let build = built(host, build)?;
    finish_export_page(host, read, &stored, build)
}

pub(crate) fn build_subject_export_member(
    host: &mut ErasureExecutionHostV1,
    read: &ExportMemberReadV1,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<Vec<u8>> {
    let (stored, build) = pin_export_member(host, read, limits, now)?;
    let build = built(host, build)?;
    finish_export_member(host, &stored, read.index, build)
}

#[cfg(target_os = "linux")]
pub(crate) fn rebuild_replay_export(
    host: &mut ErasureExecutionHostV1,
    query: super::ReplayExportQueryV1,
    limits: &ExportLimitsV1,
    now: Instant,
) -> ExportResult<super::ReplayExportV1> {
    let keep = super::ExportKeepV1::Nothing;
    let (stored, build) = super::pin_replay_export(host, query, (keep, limits), now)?;
    let mut build = built(host, build)?;
    super::finish_replay_export(host, stored, &mut build)
}
