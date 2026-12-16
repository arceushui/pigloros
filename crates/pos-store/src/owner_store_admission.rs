#![cfg(any(test, feature = "test-support"))]
//! Process-local admission selected by ADR-121, without a qualified store constructor.
//!
//! A trusted composition root must retain one shared `Arc<OwnerStoreAdmissionV1>`
//! for every supported owner/store view of the same bound context. Admission
//! precedes every lower lock and effect, including ordinary operations. A new
//! controller is for an unrelated context, never a way to recover a quarantined
//! binding. Binding, the complete handle inventory and native retirement remain
//! separate ADR-123 implementation requirements.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use pos_crypto::subject_field_read::SubjectFieldOwnerReadErrorV1;

const IDLE: u8 = 0;
const ACTIVE: u8 = 1;
const QUARANTINED: u8 = 2;

/// Nonblocking admission shared by all supported handles of one bound context.
///
/// This controller grants no key, consent, transaction or filesystem authority.
/// It has no reset or rebinding operation. A future bound root keeps it and its
/// operation guards private; exposing an ordinary adapter does not qualify it.
#[derive(Debug, Default)]
pub struct OwnerStoreAdmissionV1 {
    state: AtomicU8,
}

impl OwnerStoreAdmissionV1 {
    /// Create idle admission for a new, independently established context.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(IDLE),
        }
    }

    /// Attempt admission before acquiring any lower lock or invoking an effect.
    ///
    /// # Errors
    /// Returns `OperationActive` or `ContextQuarantined` without waiting or
    /// changing that state. Other supported ports must map these refusals to
    /// their own closed pre-effect errors.
    pub fn try_enter(&self) -> Result<OwnerStoreOperationV1<'_>, SubjectFieldOwnerReadErrorV1> {
        self.claim().map(|()| OwnerStoreOperationV1 {
            admission: self,
            armed: true,
        })
    }

    /// Attempt admission through a context that owns its controller, for an
    /// operation that must be held across several calls.
    ///
    /// `project` names the controller inside `context`. The returned guard
    /// keeps the context alive and behaves like [`OwnerStoreOperationV1`].
    ///
    /// # Errors
    /// Returns `OperationActive` or `ContextQuarantined` without waiting or
    /// changing that state.
    pub fn try_enter_owned<C>(
        context: Arc<C>,
        project: fn(&C) -> &Self,
    ) -> Result<OwnerStoreOwnedOperationV1<C>, SubjectFieldOwnerReadErrorV1> {
        project(&context)
            .claim()
            .map(|()| OwnerStoreOwnedOperationV1 {
                context,
                project,
                armed: true,
            })
    }

    fn claim(&self) -> Result<(), SubjectFieldOwnerReadErrorV1> {
        self.state
            .compare_exchange(IDLE, ACTIVE, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| ())
            .map_err(|state| {
                if state == ACTIVE {
                    SubjectFieldOwnerReadErrorV1::OperationActive
                } else {
                    SubjectFieldOwnerReadErrorV1::ContextQuarantined
                }
            })
    }

    fn settle(&self, next: u8) {
        assert_eq!(
            self.state
                .compare_exchange(ACTIVE, next, Ordering::AcqRel, Ordering::Acquire),
            Ok(ACTIVE),
            "owner/store admission invariant violated"
        );
    }
}

/// One admitted operation; dropping it while armed permanently quarantines.
///
/// The guard cannot be cloned. Explicitly drop it before releasing lower locks
/// when transaction finish fails. Clean completion is permitted only
/// after positively proved closure, secret cleanup and release of lower locks.
#[derive(Debug)]
#[must_use = "an admitted operation must finish cleanly or quarantine its context"]
pub struct OwnerStoreOperationV1<'context> {
    admission: &'context OwnerStoreAdmissionV1,
    armed: bool,
}

impl OwnerStoreOperationV1<'_> {
    /// Restore idle admission after proved cleanup and released lower resources.
    ///
    /// # Panics
    /// An unexpected internal state is an invariant violation. The bound context
    /// must not be reused; an armed guard still defaults to quarantine on unwind.
    pub fn complete_cleanly(mut self) {
        self.transition(IDLE);
    }

    fn transition(&mut self, next: u8) {
        self.admission.settle(next);
        self.armed = false;
    }
}

/// One admitted operation that owns its context; dropping it while armed
/// permanently quarantines.
///
/// It is the held form of [`OwnerStoreOperationV1`] for an operation that
/// spans several calls, so no borrow ties it to a local.
#[derive(Debug)]
#[must_use = "an admitted operation must finish cleanly or quarantine its context"]
pub struct OwnerStoreOwnedOperationV1<C> {
    context: Arc<C>,
    project: fn(&C) -> &OwnerStoreAdmissionV1,
    armed: bool,
}

impl<C> OwnerStoreOwnedOperationV1<C> {
    /// Restore idle admission after proved cleanup and released lower resources.
    ///
    /// # Panics
    /// An unexpected internal state is an invariant violation, as for
    /// [`OwnerStoreOperationV1::complete_cleanly`].
    pub fn complete_cleanly(mut self) {
        self.transition(IDLE);
    }

    fn transition(&mut self, next: u8) {
        (self.project)(&self.context).settle(next);
        self.armed = false;
    }
}

impl<C> Drop for OwnerStoreOwnedOperationV1<C> {
    fn drop(&mut self) {
        if self.armed {
            self.transition(QUARANTINED);
        }
    }
}

impl Drop for OwnerStoreOperationV1<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.transition(QUARANTINED);
        }
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;

    #[test]
    fn armed_drop_quarantines_every_existing_and_later_shared_view() {
        // Exercise the public guard in the library suite so destructor
        // regressions fail before unrelated integration and documentation tests.
        let admission = Arc::new(OwnerStoreAdmissionV1::new());
        let existing = Arc::clone(&admission);
        {
            let _operation = match admission.try_enter() {
                Ok(operation) => operation,
                Err(error) => std::panic::resume_unwind(Box::new(error)),
            };
            assert_eq!(
                admission.try_enter().err(),
                Some(SubjectFieldOwnerReadErrorV1::OperationActive)
            );
        }
        for alias in [&admission, &existing, &Arc::clone(&admission)] {
            assert_eq!(
                alias.try_enter().err(),
                Some(SubjectFieldOwnerReadErrorV1::ContextQuarantined)
            );
        }
    }

    #[test]
    fn unexpected_transition_is_an_invariant_violation_and_does_not_reset_quarantine() {
        // Safe public operations cannot forge this state/token pair. Disarm the
        // synthetic token to inspect the assertion without a second drop panic.
        let admission = OwnerStoreAdmissionV1 {
            state: AtomicU8::new(QUARANTINED),
        };
        let operation = OwnerStoreOperationV1 {
            admission: &admission,
            armed: false,
        };
        assert!(std::panic::catch_unwind(|| operation.complete_cleanly()).is_err());
        assert_eq!(
            admission.try_enter().err(),
            Some(SubjectFieldOwnerReadErrorV1::ContextQuarantined)
        );
    }

    #[derive(Default)]
    struct Context {
        admission: OwnerStoreAdmissionV1,
    }

    fn project(context: &Context) -> &OwnerStoreAdmissionV1 {
        &context.admission
    }

    #[test]
    fn owned_operation_excludes_every_other_entry_until_cleanly_completed() {
        let context = Arc::new(Context::default());
        let held = OwnerStoreAdmissionV1::try_enter_owned(Arc::clone(&context), project)
            .map_err(|error| format!("{error:?}"));
        assert!(held.is_ok());
        assert_eq!(
            context.admission.try_enter().err(),
            Some(SubjectFieldOwnerReadErrorV1::OperationActive)
        );
        assert_eq!(
            OwnerStoreAdmissionV1::try_enter_owned(Arc::clone(&context), project).err(),
            Some(SubjectFieldOwnerReadErrorV1::OperationActive)
        );
        if let Ok(held) = held {
            held.complete_cleanly();
        }
        assert!(context.admission.try_enter().is_ok());
    }

    #[test]
    fn dropping_an_armed_owned_operation_quarantines_the_context() {
        let context = Arc::new(Context::default());
        drop(OwnerStoreAdmissionV1::try_enter_owned(
            Arc::clone(&context),
            project,
        ));
        assert_eq!(
            context.admission.try_enter().err(),
            Some(SubjectFieldOwnerReadErrorV1::ContextQuarantined)
        );
        assert_eq!(
            OwnerStoreAdmissionV1::try_enter_owned(context, project).err(),
            Some(SubjectFieldOwnerReadErrorV1::ContextQuarantined)
        );
    }

    #[test]
    fn an_unexpected_owned_transition_is_an_invariant_violation() {
        let context = Arc::new(Context {
            admission: OwnerStoreAdmissionV1 {
                state: AtomicU8::new(QUARANTINED),
            },
        });
        let operation = OwnerStoreOwnedOperationV1 {
            context,
            project,
            armed: false,
        };
        assert!(std::panic::catch_unwind(|| operation.complete_cleanly()).is_err());
    }
}
