//! Export the exact verified records from a packaged qualification guest.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use super::response::RetainedResponse;
use crate::TransientServiceUnitName;

type Entries = Vec<(String, Vec<u8>)>;

impl RetainedResponse {
    pub(crate) fn export_qualification(&self, root: &Path) -> io::Result<()> {
        self.export_with(root, write_record)
    }

    pub(super) fn export_with(
        &self,
        root: &Path,
        write: impl Fn(&Path, &str, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let (component, entries) = self.qualification_entries()?;
        let directory = root.join(component);
        DirBuilder::new().mode(0o700).create(&directory)?;
        entries
            .iter()
            .try_for_each(|(name, bytes)| write(&directory, name, bytes))
    }

    fn qualification_entries(&self) -> io::Result<(String, Entries)> {
        let records = self.records();
        let wire = self.response();
        let unit =
            TransientServiceUnitName::from_attempt_id(records.termination().fields().attempt_id);
        let qualification = records.qualification.as_ref();
        let ready = qualification
            .and_then(|qualification| qualification.ready())
            .map(|ready| ready.to_canonical_cbor().ok())
            .map_or(Some(None), |encoded| encoded.map(Some));
        let (unit, ready) = present(
            unit.ok()
                .zip(qualification)
                .zip(ready)
                .map(|((unit, _), ready)| (unit, ready)),
        )?;
        let fixed = [
            ("agr1", wire.grant),
            ("rqe1", records.requested().canonical_bytes()),
            ("koe1", records.observed().canonical_bytes()),
            ("tme2", records.termination().canonical_bytes()),
            ("spr1", wire.receipt),
            ("spy1", wire.result),
        ]
        .into_iter()
        .map(|(name, bytes)| (name.to_owned(), bytes.to_vec()));
        let audit = wire
            .audit
            .iter()
            .enumerate()
            .map(|(index, frame)| (format!("sau1-{index}"), frame.clone()));
        let release = wire
            .release
            .map(|release| ("release1".to_owned(), release.to_vec()));
        let ready = ready.map(|ready| ("ready1".to_owned(), ready));
        let entries = fixed.chain(audit).chain(release).chain(ready).collect();
        Ok((unit.attempt_component().to_owned(), entries))
    }
}

fn present<T>(value: Option<T>) -> io::Result<T> {
    value
        .ok_or(io::ErrorKind::InvalidData)
        .map_err(io::Error::from)
}

fn write_record(directory: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(directory.join(name))?
        .write_all(bytes)
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn a_record_is_written_once_read_only() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        write_record(directory.path(), "one", b"bytes")?;
        let file = directory.path().join("one");
        assert_eq!(std::fs::read(&file)?, b"bytes");
        assert_eq!(
            std::fs::metadata(&file)?.permissions().mode() & 0o777,
            0o400
        );
        assert_eq!(
            write_record(directory.path(), "one", b"again").map_err(|error| error.kind()),
            Err(io::ErrorKind::AlreadyExists)
        );
        assert_eq!(
            write_record(&directory.path().join("missing"), "one", b"x")
                .map_err(|error| error.kind()),
            Err(io::ErrorKind::NotFound)
        );
        assert_eq!(present(Some(1))?, 1);
        assert_eq!(
            present::<u8>(None).map_err(|error| error.kind()),
            Err(io::ErrorKind::InvalidData)
        );
        Ok(())
    }
}
