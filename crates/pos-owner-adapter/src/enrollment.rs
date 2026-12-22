use pos_core::EntityId;
use pos_crypto::subject_key::{
    subject_owner_id, SubjectKeyWrapParamsV1, SubjectKeyWrapV1, SubjectPrfOutputV1,
    SubjectRootKeyV1,
};
use pos_crypto::subject_nonce_ledger::{
    SubjectNonceLedgerRowV1, SubjectNonceLedgerV1, SubjectStoreFileIdV1,
};
use pos_owner_bridge::encryptor_lock::linux::{
    SubjectEncryptorLock, SubjectKeyArtifactKind, SubjectKeyArtifactName,
    SubjectOwnerExclusiveGuard,
};
use pos_owner_bridge::{
    BridgeError, ConfirmedBinding, EnrollmentContext, EnrollmentPort, OwnerError, OwnerErrorKind,
    PrfOutput, RootFingerprint, SealInputs, SecureRandom,
};
use pos_owner_bridge_codec::{
    encode_subject_credential_binding, PrfInput, SubjectId, MAX_SUBJECT_CREDENTIAL_BINDING_BYTES,
};
use ulid::Ulid;
use zeroize::Zeroizing;

mod discard;
mod store;
#[cfg(any(test, feature = "test-support"))]
mod volatile;

use crate::inventory::Inventory;
use crate::RP_ID;
use discard::{discard_attempt, Attempt};
pub use store::{EnrollmentStore, RegistrationError, SubjectKeyRegistration};
#[cfg(any(test, feature = "test-support"))]
pub use volatile::*;

const RANDOM_BYTES: usize = 108;
const WRAP: OwnerError = OwnerError::new(OwnerErrorKind::Wrap);
const REGISTRY: OwnerError = OwnerError::new(OwnerErrorKind::Registry);
const DURABLE_WRITE: OwnerError = OwnerError::new(OwnerErrorKind::DurableWrite);
const WIDEST_STORE_FILE_ID: SubjectStoreFileIdV1 = SubjectStoreFileIdV1::Linux {
    device: u64::MAX,
    inode: u64::MAX,
};

pub struct EnrollmentCandidate {
    root: SubjectRootKeyV1,
    wrap: SubjectKeyWrapV1,
}

pub struct OwnerEnrollmentAdapter<'lock, S, R> {
    lock: &'lock SubjectEncryptorLock,
    owner: SubjectOwnerExclusiveGuard<'lock>,
    context: EnrollmentContext,
    subject: EntityId,
    names: [SubjectKeyArtifactName; 2],
    store: S,
    random: R,
}

impl<'lock, S: EnrollmentStore, R: SecureRandom> OwnerEnrollmentAdapter<'lock, S, R> {
    /// # Errors
    /// Returns `Owner(Registry)` for an invalid subject, unreadable or unrecognized
    /// artifact inventory, invalid or full nonce ledger, or exhausted epochs, plus any
    /// store refusal or `Unavailable(InterfaceUnavailable)` if the owner session lock is held.
    pub fn open(
        lock: &'lock SubjectEncryptorLock,
        subject_id: SubjectId,
        owner_window: Option<u64>,
        mut store: S,
        random: R,
    ) -> Result<Self, BridgeError> {
        let subject = EntityId::from_ulid(Ulid::from_bytes(*subject_id.as_bytes()));
        let owner_id = subject_owner_id(subject).or(Err(BridgeError::Owner(REGISTRY)))?;
        let owner = lock.try_lock_subject_owner_exclusive(&owner_id)?;
        let epoch = Inventory::read(lock)
            .and_then(|inventory| next_epoch(lock, &mut store, &owner_id, subject, &inventory))
            .map_err(BridgeError::Owner)?;
        let [wrap, binding] = [
            SubjectKeyArtifactKind::Wrap,
            SubjectKeyArtifactKind::Binding,
        ]
        .map(|kind| SubjectKeyArtifactName::new(kind, &owner_id, epoch));
        wrap.zip(binding)
            .map(<[_; 2]>::from)
            .map(|names| Self {
                lock,
                owner,
                context: EnrollmentContext {
                    owner_id,
                    subject_id,
                    epoch,
                    owner_window,
                },
                subject,
                names,
                store,
                random,
            })
            // Unreachable: the owner is non-nil and the epoch is at least 1.
            .ok_or(BridgeError::Owner(REGISTRY))
    }

    #[must_use]
    pub const fn context(&self) -> &EnrollmentContext {
        &self.context
    }

    fn staged_binding(
        &self,
        wrap: &SubjectKeyWrapV1,
        confirmed: &ConfirmedBinding,
    ) -> Result<Vec<u8>, OwnerError> {
        let context = &self.context;
        let params = wrap.params();
        let mut buffer = [0_u8; MAX_SUBJECT_CREDENTIAL_BINDING_BYTES];
        confirmed
            .binding()
            // Unreachable: the bridge validated this binding when it built it.
            .ok()
            .filter(|binding| {
                (
                    binding.owner_id(),
                    binding.subject_id(),
                    binding.epoch(),
                    binding.credential_id(),
                    params.subject_id,
                    params.epoch,
                ) == (
                    context.owner_id.as_str(),
                    context.subject_id,
                    context.epoch,
                    params.credential_id.as_slice(),
                    self.subject,
                    context.epoch,
                )
            })
            // Unreachable error: a validated binding always fits 4,096 bytes.
            .and_then(|binding| encode_subject_credential_binding(&binding, &mut buffer).ok())
            .map(|length| buffer[..length].to_vec())
            .ok_or(REGISTRY)
    }

    fn stage(
        &self,
        names: &[SubjectKeyArtifactName; 2],
        contents: [&[u8]; 2],
        row: SubjectNonceLedgerRowV1,
    ) -> Result<(), OwnerError> {
        names
            .iter()
            .zip(contents)
            .try_for_each(|(name, bytes)| self.lock.stage_subject_key_artifact(name, bytes))
            .or(Err(DURABLE_WRITE))
            .and_then(|()| self.stage_ledger_row(row))
    }

    fn publish(
        &mut self,
        wrap: &SubjectKeyWrapV1,
        binding: &[u8],
        row: SubjectNonceLedgerRowV1,
    ) -> Result<(), OwnerError> {
        let registration = SubjectKeyRegistration {
            owner_id: row.owner_id.clone(),
            subject_id: self.subject,
            epoch: row.epoch,
            root_material_digest: row.root_material_digest,
        };
        let (epoch, store_file_id) = (row.epoch, row.store_file_id);
        self.stage(&self.names, [&wrap.to_bytes(), binding], row)
            .map_err(RegistrationError::Refused)
            .and_then(|()| self.store.register(&registration))
            .map_err(|error| match error {
                RegistrationError::Refused(error) => {
                    let attempt = Attempt {
                        epoch,
                        store_file_id,
                        names: &self.names,
                    };
                    // A failed deletion leaves the staging record so orphan recovery
                    // finishes it at the next owner start; return the original error.
                    let _retained =
                        discard_attempt(self.lock, &self.owner, &mut self.store, &attempt);
                    error
                }
                RegistrationError::Unconfirmed(error) => error,
            })
    }

    fn stage_ledger_row(&self, row: SubjectNonceLedgerRowV1) -> Result<(), OwnerError> {
        read_ledger(self.lock)
            .and_then(|ledger| with_row(&ledger, row))
            .ok_or(DURABLE_WRITE)
            .and_then(|ledger| write_ledger(self.lock, &ledger))
    }
}

impl<S: EnrollmentStore, R: SecureRandom> EnrollmentPort for OwnerEnrollmentAdapter<'_, S, R> {
    type Candidate = EnrollmentCandidate;

    fn credential_unbound(&mut self, credential_id: &[u8]) -> Result<bool, OwnerError> {
        Inventory::read(self.lock).map(|inventory| inventory.credential_unbound(credential_id))
    }

    fn seal_candidate(
        &mut self,
        prf: PrfOutput<'_>,
        inputs: SealInputs<'_>,
    ) -> Result<(EnrollmentCandidate, RootFingerprint), OwnerError> {
        if inputs.context() != &self.context {
            return Err(REGISTRY);
        }
        seal(
            &mut self.random,
            Sealing {
                subject: self.subject,
                epoch: self.context.epoch,
                credential_id: inputs.credential_id(),
                prf_input: inputs.prf_input(),
            },
            prf.as_bytes(),
        )
    }

    fn confirm_candidate(
        &mut self,
        candidate: &EnrollmentCandidate,
        prf: PrfOutput<'_>,
    ) -> Result<RootFingerprint, OwnerError> {
        confirm(candidate, prf.as_bytes())
    }

    fn commit(
        &mut self,
        candidate: EnrollmentCandidate,
        binding: ConfirmedBinding,
    ) -> Result<(), OwnerError> {
        let binding = self.staged_binding(&candidate.wrap, &binding)?;
        let inventory = Inventory::read(self.lock)?;
        let epoch = next_epoch(
            self.lock,
            &mut self.store,
            &self.context.owner_id,
            self.subject,
            &inventory,
        )?;
        if epoch != self.context.epoch
            || !inventory.credential_unbound(&candidate.wrap.params().credential_id)
        {
            return Err(REGISTRY);
        }
        let EnrollmentCandidate { root, wrap } = candidate;
        let root_material_digest = *root.material_digest().as_bytes();
        // Only the digest is needed from here on, so the root is wiped now.
        drop(root);
        let store_file_id =
            self.store
                .commit_staging_record(&self.context.owner_id, self.subject, epoch)?;
        let row = SubjectNonceLedgerRowV1 {
            owner_id: self.context.owner_id.clone(),
            epoch,
            root_material_digest,
            store_file_id,
            data_next: 1,
            bootstrap_next: 1,
        };
        self.publish(&wrap, &binding, row)
    }

    fn abandon(&mut self, _candidate: EnrollmentCandidate) {}
}

#[derive(Clone, Copy)]
struct Sealing<'a> {
    subject: EntityId,
    epoch: u64,
    credential_id: &'a [u8],
    prf_input: PrfInput,
}

fn seal(
    random: &mut impl SecureRandom,
    sealing: Sealing<'_>,
    prf: &[u8; 32],
) -> Result<(EnrollmentCandidate, RootFingerprint), OwnerError> {
    let mut drawn = Zeroizing::new([0_u8; RANDOM_BYTES]);
    random.fill(drawn.as_mut_slice()).or(Err(WRAP))?;
    let root = SubjectRootKeyV1::from_bytes(std::array::from_fn(|index| drawn[index]));
    let params = SubjectKeyWrapParamsV1 {
        subject_id: sealing.subject,
        epoch: sealing.epoch,
        rp_id: RP_ID.to_owned(),
        credential_id: sealing.credential_id.to_vec(),
        prf_input: *sealing.prf_input.as_bytes(),
        wrap_salt: std::array::from_fn(|index| drawn[32 + index]),
        subkey_salt: std::array::from_fn(|index| drawn[64 + index]),
        wrap_nonce: std::array::from_fn(|index| drawn[96 + index]),
    };
    let prf = SubjectPrfOutputV1::from_bytes(*prf);
    SubjectKeyWrapV1::seal(params, &root, &prf)
        .map(|wrap| {
            let fingerprint = fingerprint(&root);
            (EnrollmentCandidate { root, wrap }, fingerprint)
        })
        // Unreachable: the subject is non-nil, the epoch at least 1, the RP ID
        // fixed and canonical, and the bridge's verifier bounds the credential ID
        // to 1-1,024 bytes.
        .or(Err(WRAP))
}

fn confirm(candidate: &EnrollmentCandidate, prf: &[u8; 32]) -> Result<RootFingerprint, OwnerError> {
    candidate
        .wrap
        .open(&SubjectPrfOutputV1::from_bytes(*prf))
        .map(|root| fingerprint(&root))
        .or(Err(WRAP))
}

fn fingerprint(root: &SubjectRootKeyV1) -> RootFingerprint {
    RootFingerprint::from_bytes(*root.material_digest().as_bytes())
}

fn next_epoch(
    lock: &SubjectEncryptorLock,
    store: &mut impl EnrollmentStore,
    owner_id: &str,
    subject: EntityId,
    inventory: &Inventory,
) -> Result<u64, OwnerError> {
    let registry = store.registry_epoch_ceiling(owner_id, subject)?;
    let ledger = read_ledger(lock).ok_or(REGISTRY)?;
    let ledger_ceiling = ledger
        .rows()
        .filter(|row| row.owner_id == owner_id)
        .map(|row| row.epoch)
        .max()
        .unwrap_or_default();
    registry
        .max(inventory.epoch_ceiling(owner_id))
        .max(ledger_ceiling)
        .checked_add(1)
        .filter(|epoch| {
            let probe = SubjectNonceLedgerRowV1 {
                owner_id: owner_id.to_owned(),
                epoch: *epoch,
                root_material_digest: [0; 32],
                store_file_id: WIDEST_STORE_FILE_ID,
                data_next: 1,
                bootstrap_next: 1,
            };
            with_row(&ledger, probe).is_some()
        })
        .ok_or(REGISTRY)
}

fn with_row(
    ledger: &SubjectNonceLedgerV1,
    row: SubjectNonceLedgerRowV1,
) -> Option<SubjectNonceLedgerV1> {
    let mut rows: Vec<_> = ledger.rows().cloned().chain([row]).collect();
    rows.sort_by(|left, right| (&left.owner_id, left.epoch).cmp(&(&right.owner_id, right.epoch)));
    SubjectNonceLedgerV1::new(rows).ok()
}

pub(crate) fn write_ledger(
    lock: &SubjectEncryptorLock,
    ledger: &SubjectNonceLedgerV1,
) -> Result<(), OwnerError> {
    lock.replace_nonce_ledger_bytes(ledger.as_bytes())
        .ok()
        .and_then(|()| lock.read_nonce_ledger_bytes().ok())
        .filter(|read| read.as_slice() == ledger.as_bytes())
        .map(drop)
        .ok_or(DURABLE_WRITE)
}

pub(crate) fn read_ledger(lock: &SubjectEncryptorLock) -> Option<SubjectNonceLedgerV1> {
    lock.read_nonce_ledger_bytes()
        .ok()
        .and_then(|bytes| SubjectNonceLedgerV1::from_bytes(&bytes).ok())
}

#[cfg(test)]
mod tests;
