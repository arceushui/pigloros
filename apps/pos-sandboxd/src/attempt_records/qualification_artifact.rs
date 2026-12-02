//! Export the exact verified records from a packaged qualification guest.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use super::response::RetainedResponse;
use crate::{TransientServiceUnitName, TERMINAL_QUALIFICATION_DIRECTORY};

impl RetainedResponse {
    pub(crate) fn export_qualification(&self) -> io::Result<()> {
        let records = self.records();
        let qualification = records
            .qualification
            .as_ref()
            .ok_or(io::ErrorKind::InvalidData)?;
        let attempt_id = records.termination().fields().attempt_id;
        let unit = TransientServiceUnitName::from_attempt_id(attempt_id)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let directory = Path::new(TERMINAL_QUALIFICATION_DIRECTORY).join(unit.attempt_component());
        DirBuilder::new().mode(0o700).create(&directory)?;
        let wire = self.response();
        for (name, bytes) in [
            ("agr1", wire.grant),
            ("rqe1", records.requested().canonical_bytes()),
            ("koe1", records.observed().canonical_bytes()),
            ("tme2", records.termination().canonical_bytes()),
            ("spr1", wire.receipt),
            ("spy1", wire.result),
        ] {
            write_record(&directory, name, bytes)?;
        }
        for (index, frame) in wire.audit.iter().enumerate() {
            write_record(&directory, &format!("sau1-{index}"), frame)?;
        }
        if let Some(release) = wire.release {
            write_record(&directory, "release1", release)?;
        }
        if let Some(ready) = qualification.ready() {
            let bytes = ready
                .to_canonical_cbor()
                .map_err(|_| io::ErrorKind::InvalidData)?;
            write_record(&directory, "ready1", &bytes)?;
        }
        Ok(())
    }
}

fn write_record(directory: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(directory.join(name))?
        .write_all(bytes)
}
