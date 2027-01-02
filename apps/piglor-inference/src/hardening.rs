//! Keeps the memory of this process, with its keys, out of crash reports.

use rustix::io::Result;
use rustix::process::{set_dumpable_behavior, setrlimit, DumpableBehavior, Resource, Rlimit};

/// Makes the process not dumpable and sets its core limit to 0.
///
/// # Errors
/// Returns the error of a setting that the kernel refuses.
pub fn harden_process() -> Result<()> {
    let none = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    set_dumpable_behavior(DumpableBehavior::NotDumpable)
        .and_then(|()| setrlimit(Resource::Core, none))
}
