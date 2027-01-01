//! The check of a whole series from its saved volumes.

use std::collections::BTreeSet;
use std::path::Path;

use super::manifest::{Manifest, TimelineKey};
use super::volume::{Timelines, Volume};
use super::{
    volume_report, SubjectExportSeriesError, SubjectExportSeriesGap as Gap,
    SubjectExportSeriesReport, TrustedExportKey,
};

/// Check the series saved in `directories`, one volume each, in any order.
///
/// Each volume is verified with the key of `trusted` that has its signature's
/// epoch. A volume that is missing or does not link to the others leaves the
/// series not complete, and each volume is then checked alone.
///
/// # Errors
/// The [`SubjectExportSeriesError`] of the first volume that fails a check of
/// its own.
pub fn verify_saved_subject_export_series(
    directories: &[&Path],
    trusted: &[TrustedExportKey],
) -> Result<SubjectExportSeriesReport, SubjectExportSeriesError> {
    let mut volumes = directories
        .iter()
        .enumerate()
        .map(|(directory, path)| {
            Volume::read(path, trusted)
                .map(|volume| (directory, volume))
                .map_err(|error| SubjectExportSeriesError { directory, error })
        })
        .collect::<Result<Vec<_>, _>>()?;
    volumes.sort_by_key(|(_, volume)| volume.manifest.volume);
    let (joined, gap) = match join(&volumes) {
        Ok(joined) => (Some(joined), None),
        Err(gap) => (None, Some(gap)),
    };
    let reports = volumes
        .iter()
        .map(|(directory, volume)| {
            let timelines = joined.as_ref().unwrap_or(&volume.timelines);
            volume_report(volume, timelines).map_err(|error| SubjectExportSeriesError {
                directory: *directory,
                error,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SubjectExportSeriesReport {
        volumes: reports,
        gap,
    })
}

/// The Timelines of the whole series, when the volumes, sorted by number, are
/// all of it and link to each other.
fn join(volumes: &[(usize, Volume)]) -> Result<Timelines, Gap> {
    let manifests: Vec<&Manifest> = volumes.iter().map(|(_, volume)| &volume.manifest).collect();
    check_chain(&manifests)?;
    let mut joined = Timelines::new();
    let mut seen = BTreeSet::new();
    for (_, volume) in volumes {
        let number = volume.manifest.volume;
        if !continues(&volume.manifest, &mut seen) {
            return Err(Gap::Timeline(number));
        }
        for (key, timeline) in &volume.timelines {
            if !joined.entry(*key).or_default().join(timeline) {
                return Err(Gap::Timeline(number));
            }
        }
    }
    Ok(joined)
}

/// Whether the volumes are numbered from 1, each links to the one before it,
/// and the last names no next one.
fn check_chain(manifests: &[&Manifest]) -> Result<(), Gap> {
    let first = *manifests.first().ok_or(Gap::Volume(1))?;
    if first.volume != 1 {
        return Err(Gap::Volume(1));
    }
    let mut previous = first;
    for (&manifest, number) in manifests.iter().skip(1).zip(2_u64..) {
        if manifest.volume != number {
            return Err(Gap::Volume(number));
        }
        if let Some(field) = manifest.broken_link(first, previous) {
            return Err(Gap::Link(number, field));
        }
        previous = manifest;
    }
    if previous.has_next() {
        Err(Gap::Volume(previous.volume.saturating_add(1)))
    } else {
        Ok(())
    }
}

/// Whether the parts of `manifest` carry on from the volumes in `seen`: the
/// Timeline its start cuts was listed before and is listed again, and no
/// other one was.
fn continues(manifest: &Manifest, seen: &mut BTreeSet<TimelineKey>) -> bool {
    let listed = manifest.timelines();
    let cut = manifest.start_at.continued().map(|part| part.timeline);
    let carried = cut.is_none_or(|cut| listed.contains(&cut) && seen.contains(&cut));
    let new = listed
        .iter()
        .all(|timeline| Some(*timeline) == cut || !seen.contains(timeline));
    seen.extend(listed);
    carried && new
}
