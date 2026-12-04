//! Recover a dead provider's stale endpoints and previous attempt as a restart does.

use std::ffi::OsString;
use std::io::Write;
use std::time::Duration;

use tokio::time::Instant;

use super::{report_line, ConformanceError};
use crate::{NetlinkNamespaceControl, NetworkNamespaces, SystemdTransientUnitTransport};

fn unavailable(error: impl std::fmt::Debug) -> ConformanceError {
    ConformanceError::Execute(format!("{error:?}"))
}

const RECOVERY_WINDOW: Duration = Duration::from_mins(2);

pub(super) async fn run(
    arguments: &[OsString],
    report: &mut (impl Write + Send),
) -> Result<(), ConformanceError> {
    let previous = attempt_argument(arguments)?;
    pos_reference::root_selector::test_support::remove_stale_provider_endpoints()?;
    let transport = SystemdTransientUnitTransport::connect_system()
        .await
        .map_err(unavailable)?;
    crate::provider_lifecycle::host_cleanup(
        &transport,
        &[previous],
        Instant::now() + RECOVERY_WINDOW,
        NetlinkNamespaceControl::new(NetworkNamespaces::system()),
    )
    .await
    .map_err(unavailable)?;
    report_line(report, "recovered")
}

fn attempt_argument(arguments: &[OsString]) -> Result<[u8; 16], ConformanceError> {
    let text = match arguments {
        [text] => text.to_str().filter(|text| text.len() == 32),
        _ => None,
    };
    let mut id = [0; 16];
    for (index, byte) in id.iter_mut().enumerate() {
        let pair = text.and_then(|text| text.get(index * 2..index * 2 + 2));
        *byte = pair
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(usage_error)?;
    }
    Ok(id)
}

const fn usage_error() -> ConformanceError {
    ConformanceError::RecoverEndpointsUsage
}
