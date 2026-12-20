#![cfg(any(test, feature = "test-support"))]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use super::SubjectEncryptorLock;
use crate::{BridgeError, UnavailableCode};

const OWNER_PREFIX: &str = "subject:";
const OWNER_HEX_LENGTH: usize = 32;
const REFUSED: BridgeError = BridgeError::Unavailable(UnavailableCode::InterfaceUnavailable);

#[derive(Debug, Default)]
pub(super) struct SubjectOwnerLocks {
    holders: Mutex<Holders>,
}

#[derive(Debug, Default)]
struct Holders {
    shared: BTreeMap<String, usize>,
    exclusive: BTreeSet<String>,
}

#[derive(Debug)]
#[must_use = "dropping the guard releases the subject-owner lock"]
pub struct SubjectOwnerSharedGuard<'lock> {
    locks: &'lock SubjectOwnerLocks,
    owner_id: String,
}

#[derive(Debug)]
#[must_use = "dropping the guard releases the subject-owner lock"]
pub struct SubjectOwnerExclusiveGuard<'lock> {
    locks: &'lock SubjectOwnerLocks,
    owner_id: String,
}

impl SubjectEncryptorLock {
    /// # Errors
    /// Returns `Unavailable(InterfaceUnavailable)` for any other owner
    /// spelling, while the owner's exclusive lock is held, or after a panic
    /// inside the lock table. A refusal leaves no hold behind, and the error
    /// does not say which of these causes refused it.
    pub fn try_lock_subject_owner_shared(
        &self,
        owner_id: &str,
    ) -> Result<SubjectOwnerSharedGuard<'_>, BridgeError> {
        self.subject_owners.hold(owner_id, |holders| {
            admit(!holders.exclusive.contains(owner_id)).map(|()| {
                let owner_id = owner_id.to_owned();
                *holders.shared.entry(owner_id.clone()).or_default() += 1;
                SubjectOwnerSharedGuard {
                    locks: &self.subject_owners,
                    owner_id,
                }
            })
        })
    }

    /// # Errors
    /// Returns `Unavailable(InterfaceUnavailable)` for any other owner
    /// spelling, while any holder of this owner remains, or after a panic
    /// inside the lock table. A refusal leaves no hold behind, and the error
    /// does not say which of these causes refused it.
    pub fn try_lock_subject_owner_exclusive(
        &self,
        owner_id: &str,
    ) -> Result<SubjectOwnerExclusiveGuard<'_>, BridgeError> {
        self.subject_owners.hold(owner_id, |holders| {
            admit(!holders.exclusive.contains(owner_id) && !holders.shared.contains_key(owner_id))
                .map(|()| {
                    let owner_id = owner_id.to_owned();
                    holders.exclusive.insert(owner_id.clone());
                    SubjectOwnerExclusiveGuard {
                        locks: &self.subject_owners,
                        owner_id,
                    }
                })
        })
    }
}

impl SubjectOwnerLocks {
    fn hold<T>(
        &self,
        owner_id: &str,
        take: impl FnOnce(&mut Holders) -> Result<T, BridgeError>,
    ) -> Result<T, BridgeError> {
        admit(is_subject_owner(owner_id))
            .and_then(|()| self.holders.lock().map_err(|_| REFUSED))
            .and_then(|mut holders| take(&mut holders))
    }

    fn release(&self, release: impl FnOnce(&mut Holders)) {
        // A release only removes this guard's own hold, so it proceeds even
        // after a panic elsewhere; acquisition stays refused in that case.
        release(&mut self.holders.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

impl SubjectOwnerSharedGuard<'_> {
    #[must_use]
    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }
}

impl SubjectOwnerExclusiveGuard<'_> {
    #[must_use]
    pub fn owner_id(&self) -> &str {
        &self.owner_id
    }

    pub(super) fn holds(&self, lock: &SubjectEncryptorLock, owner_id: &str) -> bool {
        std::ptr::eq(self.locks, &raw const lock.subject_owners) && self.owner_id == owner_id
    }
}

impl Drop for SubjectOwnerSharedGuard<'_> {
    fn drop(&mut self) {
        self.locks.release(|holders| {
            holders.shared.retain(|owner_id, count| {
                if *owner_id == self.owner_id {
                    *count -= 1;
                }
                *count > 0
            });
        });
    }
}

impl Drop for SubjectOwnerExclusiveGuard<'_> {
    fn drop(&mut self) {
        self.locks.release(|holders| {
            holders.exclusive.remove(&self.owner_id);
        });
    }
}

fn is_subject_owner(owner_id: &str) -> bool {
    owner_id.strip_prefix(OWNER_PREFIX).is_some_and(|digits| {
        digits.len() == OWNER_HEX_LENGTH
            && digits
                .bytes()
                .all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
            && digits.bytes().any(|digit| digit != b'0')
    })
}

fn admit(accepted: bool) -> Result<(), BridgeError> {
    accepted.then_some(()).ok_or(REFUSED)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryptor_lock_test_support::Sandbox;

    type TestResult = Result<(), Box<dyn std::error::Error>>;
    const OWNER: &str = "subject:0123456789abcdef0123456789abcdef";

    #[test]
    fn a_panic_inside_the_table_refuses_new_holds_but_still_releases() -> TestResult {
        // Chained rather than `?`-propagated: the unit-test code in a source
        // file is counted by the changed-code coverage gate, and a `?` error
        // arm that no test can reach is an uncovered region.
        Sandbox::new().and_then(|root| {
            SubjectEncryptorLock::acquire(&root.0)
                .map_err(Box::<dyn std::error::Error>::from)
                .and_then(|lock| {
                    lock.try_lock_subject_owner_shared(OWNER)
                        .map_err(Box::<dyn std::error::Error>::from)
                        .map(|shared| poisoned_table_refuses_then_releases(&lock, shared))
                })
        })
    }

    fn poisoned_table_refuses_then_releases(
        lock: &SubjectEncryptorLock,
        shared: SubjectOwnerSharedGuard<'_>,
    ) {
        let poisoned = std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let _holders = lock.subject_owners.holders.lock();
                    // Unwind while the table is held, which poisons it.
                    std::panic::resume_unwind(Box::new("poison the subject-owner lock table"))
                })
                .join()
        });
        assert!(poisoned.is_err());
        assert_eq!(
            lock.try_lock_subject_owner_shared(OWNER).err(),
            Some(REFUSED)
        );
        assert_eq!(
            lock.try_lock_subject_owner_exclusive(OWNER).err(),
            Some(REFUSED)
        );
        drop(shared);
        assert!(no_holds(
            &lock
                .subject_owners
                .holders
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        ));
    }

    fn no_holds(holders: &Holders) -> bool {
        holders.shared.is_empty() && holders.exclusive.is_empty()
    }
}
