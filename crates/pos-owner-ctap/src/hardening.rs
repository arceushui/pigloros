use rustix::process::{set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HardeningError;

/// # Errors
/// Returns [`HardeningError`] when the kernel refuses either setting.
pub fn harden_process() -> Result<(), HardeningError> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .and_then(|()| {
            setrlimit(
                Resource::Core,
                Rlimit {
                    current: Some(0),
                    maximum: Some(0),
                },
            )
        })
        .or(Err(HardeningError))
}
