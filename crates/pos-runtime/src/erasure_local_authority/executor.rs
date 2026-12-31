use pos_core::{
    ErasureAuthorityExecutionV1, ErasureErrorV1, ErasureHostErrorV1, ErasureOwnerCommandV1,
    ErasureOwnerResultV1, ErasureReferenceV1,
};

use crate::erasure_host::LocalOwnerRunV1;
use crate::{ErasureCommandSenderV1, ErasureExecutionHostV1};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LocalErasureExecutorV1;

const fn execution_error(error: ErasureHostErrorV1) -> ErasureErrorV1 {
    match error {
        ErasureHostErrorV1::Conflict => ErasureErrorV1::PolicyConflict,
        _ => ErasureErrorV1::ProvenanceMissing,
    }
}

impl LocalErasureExecutorV1 {
    /// # Errors
    /// The payload-free host error of the outbox read, or of the first
    /// command that made no owner result durable; the replay stops there.
    pub fn replay(
        host: &mut ErasureExecutionHostV1,
        request: ErasureReferenceV1,
    ) -> Result<Vec<ErasureOwnerResultV1>, ErasureHostErrorV1> {
        host.command_sender().and_then(|mut sender| {
            sender
                .dispatched_owner_commands(request)
                .and_then(|commands| {
                    commands
                        .iter()
                        .map(|command| Self::run_to_result(&mut sender, command))
                        .collect()
                })
        })
    }

    pub(super) fn run(
        sender: &mut ErasureCommandSenderV1<'_>,
        command: &ErasureOwnerCommandV1,
    ) -> Result<LocalOwnerRunV1, ErasureHostErrorV1> {
        sender.execute_local_owner(command)
    }

    fn run_to_result(
        sender: &mut ErasureCommandSenderV1<'_>,
        command: &ErasureOwnerCommandV1,
    ) -> Result<ErasureOwnerResultV1, ErasureHostErrorV1> {
        until_finished(|| Self::run(sender, command))
    }
}

fn until_finished<R>(
    mut run: impl FnMut() -> Result<LocalOwnerRunV1<R>, ErasureHostErrorV1>,
) -> Result<R, ErasureHostErrorV1> {
    loop {
        match run()? {
            LocalOwnerRunV1::Ran(result) => return Ok(result),
            LocalOwnerRunV1::Held => return Err(ErasureHostErrorV1::AdapterFailure),
            LocalOwnerRunV1::Unfinished => {}
        }
    }
}

impl ErasureAuthorityExecutionV1 for LocalErasureExecutorV1 {
    type Context = ErasureExecutionHostV1;

    fn execute(
        &mut self,
        command: &ErasureOwnerCommandV1,
        context: &mut ErasureExecutionHostV1,
    ) -> Result<ErasureOwnerResultV1, ErasureErrorV1> {
        context
            .command_sender()
            .and_then(|mut sender| Self::run_to_result(&mut sender, command))
            .map_err(execution_error)
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    fn finished(
        outcomes: &[Result<LocalOwnerRunV1<usize>, ErasureHostErrorV1>],
    ) -> Result<usize, ErasureHostErrorV1> {
        let mut outcomes = outcomes.iter().copied();
        until_finished(|| outcomes.next().unwrap_or(Err(ErasureHostErrorV1::Conflict)))
    }

    #[test]
    fn an_owner_command_runs_until_its_result() {
        let unfinished = Ok(LocalOwnerRunV1::Unfinished);
        assert_eq!(
            finished(&[unfinished, unfinished, Ok(LocalOwnerRunV1::Ran(3))]),
            Ok(3)
        );
        assert_eq!(
            finished(&[unfinished, Ok(LocalOwnerRunV1::Held)]),
            Err(ErasureHostErrorV1::AdapterFailure)
        );
        assert_eq!(finished(&[unfinished]), Err(ErasureHostErrorV1::Conflict));
    }
}
