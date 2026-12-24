//! The signed checkpoint as the commit point of the store: resolving the current one against the
//! caller's history pin, reading the trust and the manifest it binds, and signing the next one.

use super::references::{
    profile_key, tombstone_key, PROFILE_SPACE, REFERENCE_SPACE, REPORT_SPACE, TOMBSTONE_SPACE,
};
use super::{
    admission, history_entry, ConformancePublicationErrorV1 as Error,
    ConformancePublicationIndexV1, ConformancePublicationStorePortV1, ConformancePublisherV1,
    ConformanceRemovalV1, ConformanceTrustBundleV1, ConformanceTrustPinsV1, CreateOutcomeV1,
    PublishedObjectKindV1, PublishedObjectV1, StoreEntryV1,
};
use crate::{
    sign_history_checkpoint_v1, verify_history_checkpoint_v1, ConformanceArtifactKindV1,
    ConformanceCheckpointPositionV1 as Position, ConformanceGovernanceErrorV1,
    ConformanceHistoryCheckpointErrorV1 as CheckpointError, ConformanceHistoryCheckpointRequestV1,
    ConformanceHistoryCheckpointV1, ConformanceHistoryPredecessorV1,
    ConformanceHistoryReadModeV1 as Mode, ConformanceHistorySegmentV1, ConformanceHistoryV1,
    ConformanceManifestDiffV1, ConformanceManifestErrorV1, ConformanceManifestKindV1,
    ConformanceManifestTrieV1, ConformanceManifestUpdateV1, ConformanceSignedHistoryCheckpointV1,
    ConformanceTrustAdmissionErrorV1, ConformanceTrustAdmissionV1, ConformanceTrustPolicyV1,
    HistorySignerV1, ManifestNodeSourceV1, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1,
    MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1, MAX_HISTORY_CHECKPOINT_BYTES_V1,
    MAX_STORE_MANIFEST_NODE_BYTES_V1, MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
};
use pos_core::KeyRegistrySigningPortV1;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

/// The caller-pinned checkpoint of a store, which it cannot be rolled back behind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConformanceHistoryAnchorV1 {
    pub sequence: u64,
    /// BLAKE3 of the pinned checkpoint's envelope bytes.
    pub checkpoint_digest: [u8; 32],
}

impl ConformanceHistoryAnchorV1 {
    pub(super) fn of(signed: &ConformanceSignedHistoryCheckpointV1) -> Self {
        Self {
            sequence: signed.checkpoint().sequence,
            checkpoint_digest: signed.digest(),
        }
    }
}

/// An entry to create and its bytes.
pub(super) type Content<'a> = (StoreEntryV1, Cow<'a, [u8]>);

/// The newest and the pinned checkpoint of a store, before any trust is judged.
pub(super) struct Head {
    pinned: ConformanceHistoryCheckpointV1,
    anchor: ConformanceHistoryAnchorV1,
    envelope: Vec<u8>,
    newest: ConformanceHistoryCheckpointV1,
    position: Position,
}

/// The CTP1 chain and TPS1 snapshots a store holds for one policy, with the roots of the
/// chain's revocation sets.
struct StoredTrust {
    chain: Vec<Vec<u8>>,
    snapshots: Vec<Vec<u8>>,
    roots: BTreeSet<[u8; 32]>,
}

/// What a signing call supplies to resolve the checkpoint it builds on.
#[derive(Clone, Copy)]
pub(super) struct WriteRequest<'a> {
    pub(super) admission: &'a ConformanceTrustAdmissionV1<'a>,
    pub(super) anchor: ConformanceHistoryAnchorV1,
    pub(super) trusted_second: i64,
    pub(super) valid_through: &'a str,
}

/// A checkpoint that a signing call builds on, resolved in writer mode.
pub(super) struct Writing<'a> {
    pub(super) request: WriteRequest<'a>,
    top: ConformanceSignedHistoryCheckpointV1,
}

impl Writing<'_> {
    pub(super) const fn manifest_root(&self) -> Option<[u8; 32]> {
        self.top.checkpoint().manifest_root
    }
}

/// Manifest nodes read from the store.
pub(super) struct StoreNodes<'a, S>(&'a S);

impl<S: ConformancePublicationStorePortV1> ManifestNodeSourceV1 for StoreNodes<'_, S> {
    type Error = Error;

    fn node(&self, digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Error> {
        self.0
            .read(
                &StoreEntryV1::ManifestNode(*digest),
                MAX_STORE_MANIFEST_NODE_BYTES_V1,
            )
            .map(|bytes| bytes.map(Cow::Owned))
    }
}

/// A node source that keeps every node it served and does not load a kept one again.
struct Recording<F> {
    load: F,
    seen: RefCell<BTreeMap<[u8; 32], Vec<u8>>>,
}

impl<F: Fn(&[u8; 32]) -> Result<Option<Vec<u8>>, Error>> ManifestNodeSourceV1 for Recording<F> {
    type Error = Error;

    fn node(&self, digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Error> {
        let kept = self.seen.borrow().get(digest).cloned();
        let bytes = kept.map_or_else(|| (self.load)(digest), |bytes| Ok(Some(bytes)))?;
        if let Some(bytes) = &bytes {
            self.seen.borrow_mut().insert(*digest, bytes.clone());
        }
        Ok(bytes.map(Cow::Owned))
    }
}

/// Every node of the revocation sets with these roots, by node digest.
fn revocation_nodes(
    roots: BTreeSet<[u8; 32]>,
    load: impl Fn(&[u8; 32]) -> Result<Option<Vec<u8>>, Error>,
) -> Result<BTreeMap<[u8; 32], Vec<u8>>, Error> {
    let source = Recording {
        load,
        seen: RefCell::default(),
    };
    let trie = ConformanceManifestTrieV1 {
        kind: ConformanceManifestKindV1::RevocationSet,
        source: &source,
    };
    for root in roots {
        trie.enumerate(Some(root), &[])
            .map_err(|error| manifest_error(error, StoreEntryV1::RevocationNode))?;
    }
    Ok(source.seen.into_inner())
}

/// The publication error of a trie operation whose nodes are the entries `entry` names.
fn manifest_error(
    error: ConformanceManifestErrorV1<Error>,
    entry: fn([u8; 32]) -> StoreEntryV1,
) -> Error {
    match error {
        ConformanceManifestErrorV1::Source(Error::InputTooLarge)
        | ConformanceManifestErrorV1::NodeInvalid
        | ConformanceManifestErrorV1::EntryInvalid => Error::ManifestNodeInvalid,
        ConformanceManifestErrorV1::Source(error) => error,
        ConformanceManifestErrorV1::NodeMismatch(digest) => {
            Error::CheckpointEntryMismatch(entry(digest))
        }
    }
}

/// The publication error of a refused checkpoint.
pub(super) const fn checkpoint_error(error: CheckpointError) -> Error {
    match error {
        CheckpointError::Envelope(_)
        | CheckpointError::PayloadType
        | CheckpointError::Record(_)
        | CheckpointError::SnapshotBinding
        | CheckpointError::BeyondTrustPolicy
        | CheckpointError::IssuedInFuture => Error::HistoryCheckpointInvalid,
        CheckpointError::NotPinned | CheckpointError::TrustPolicyNotOnChain => {
            Error::HistoryRolledBack
        }
        CheckpointError::SignerNotAdmitted(refusal) => {
            Error::HistoryCheckpointSignerNotAdmitted(refusal)
        }
        CheckpointError::Signature(_) => Error::HistoryCheckpointSignature,
        CheckpointError::RevocationLookup(_) => {
            Error::TrustBundle(ConformanceTrustAdmissionErrorV1::RevocationSet)
        }
        CheckpointError::Revoked => Error::HistoryCheckpointRevoked,
        CheckpointError::Stale => Error::HistoryCheckpointStale,
        CheckpointError::Validity => Error::HistoryCheckpointValidity,
        CheckpointError::Signing(error) => Error::HistoryCheckpointSigning(error),
    }
}

fn decode_checkpoint(envelope: &[u8]) -> Result<ConformanceHistoryCheckpointV1, Error> {
    ConformanceHistoryCheckpointV1::from_envelope(envelope)
        .map(|(_, checkpoint)| checkpoint)
        .map_err(checkpoint_error)
}

fn same_store(a: &ConformanceHistoryCheckpointV1, b: &ConformanceHistoryCheckpointV1) -> bool {
    a.store_id == b.store_id && a.store_nonce == b.store_nonce
}

/// Admit the signer of the next checkpoint by the current policy of `admission`, before anything
/// is read for the write.
pub(super) fn admit_history_signer<R: KeyRegistrySigningPortV1>(
    admission: &ConformanceTrustAdmissionV1<'_>,
    trusted_second: i64,
    signer: &HistorySignerV1<'_, R>,
) -> Result<(), Error> {
    signer
        .admit(admission, trusted_second)
        .map_err(checkpoint_error)
}

/// The entries that hold the trust of a bundle the admission accepted: its CTP1 chain, the TPS1
/// each policy binds and the nodes of their revocation sets.
pub(super) fn trust_content<'a>(
    trust: &ConformanceTrustBundleV1<'a>,
    admission: &ConformanceTrustAdmissionV1<'_>,
) -> Result<Vec<Content<'a>>, Error> {
    let object = |kind, bytes: &'a [u8]| {
        let name = *blake3::hash(bytes).as_bytes();
        let entry = StoreEntryV1::Object(PublishedObjectV1 { kind, name });
        (entry, Cow::Borrowed(bytes))
    };
    let bound: BTreeSet<[u8; 32]> = admission.bound_snapshot_digests().into_iter().collect();
    let supplied: BTreeMap<[u8; 32], &[u8]> = trust
        .revocation_nodes
        .iter()
        .filter_map(|bytes| bytes.last_chunk().map(|digest| (*digest, *bytes)))
        .collect();
    let roots = trust
        .policy_chain
        .iter()
        .flat_map(|bytes| ConformanceTrustPolicyV1::from_canonical_cbor(bytes))
        .filter_map(|policy| policy.revocation_set_root)
        .collect();
    let nodes = revocation_nodes(roots, |digest| {
        Ok(supplied.get(digest).map(|bytes| bytes.to_vec()))
    })?;
    let policies = trust
        .policy_chain
        .iter()
        .map(|bytes| object(PublishedObjectKindV1::TrustPolicy, bytes));
    let snapshots = trust
        .trust_policy_snapshots
        .iter()
        .filter(|bytes| bound.contains(blake3::hash(bytes).as_bytes()))
        .map(|bytes| object(PublishedObjectKindV1::TrustSnapshot, bytes));
    let nodes = nodes
        .into_iter()
        .map(|(digest, bytes)| (StoreEntryV1::RevocationNode(digest), Cow::Owned(bytes)));
    Ok(policies.chain(snapshots).chain(nodes).collect())
}

impl<S: ConformancePublicationStorePortV1> ConformancePublisherV1<S> {
    fn read_checkpoint(&self, sequence: u64) -> Result<Vec<u8>, Error> {
        match self.store.read(
            &StoreEntryV1::Checkpoint(sequence),
            MAX_HISTORY_CHECKPOINT_BYTES_V1,
        ) {
            Ok(Some(bytes)) => Ok(bytes),
            Ok(None) => Err(Error::HistoryRolledBack),
            Err(Error::InputTooLarge) => Err(Error::HistoryCheckpointInvalid),
            Err(error) => Err(error),
        }
    }

    /// The pinned checkpoint and the newest one. A writer requires them to be the same.
    fn head(&self, anchor: ConformanceHistoryAnchorV1, mode: Mode) -> Result<Head, Error> {
        let pinned_envelope = self.read_checkpoint(anchor.sequence)?;
        if *blake3::hash(&pinned_envelope).as_bytes() != anchor.checkpoint_digest {
            return Err(Error::HistoryRolledBack);
        }
        let pinned = decode_checkpoint(&pinned_envelope)?;
        let last = self
            .store
            .checkpoint_sequences()?
            .into_iter()
            .fold(anchor.sequence, u64::max);
        let (envelope, newest, position) = if last == anchor.sequence {
            let digest = anchor.checkpoint_digest;
            (pinned_envelope, pinned.clone(), Position::Pinned { digest })
        } else if mode == Mode::Writer {
            return Err(Error::HistoryCheckpointUnpinned);
        } else {
            let envelope = self.read_checkpoint(last)?;
            let newest = decode_checkpoint(&envelope)?;
            (envelope, newest, Position::AbovePin)
        };
        if newest.sequence != last || !same_store(&newest, &pinned) {
            return Err(Error::HistoryCheckpointInvalid);
        }
        Ok(Head {
            pinned,
            anchor,
            envelope,
            newest,
            position,
        })
    }

    /// Verify the newest checkpoint of `head`, its links down to the pinned one and that its
    /// manifest keeps everything the pinned one holds.
    fn check_head(
        &self,
        head: &Head,
        admission: &ConformanceTrustAdmissionV1<'_>,
        trusted_second: i64,
        mode: Mode,
    ) -> Result<ConformanceSignedHistoryCheckpointV1, Error> {
        let top = verify_history_checkpoint_v1(
            &head.envelope,
            admission,
            trusted_second,
            mode,
            head.position,
        )
        .map_err(checkpoint_error)?;
        self.walk(head, admission)?;
        if admission
            .policy_at(&head.pinned.current_trust_policy_object)
            .is_none()
        {
            return Err(Error::HistoryRolledBack);
        }
        self.check_extension(head.pinned.manifest_root, head.newest.manifest_root)?;
        Ok(top)
    }

    /// Follow the links from the newest checkpoint down to the pinned one.
    fn walk(&self, head: &Head, admission: &ConformanceTrustAdmissionV1<'_>) -> Result<(), Error> {
        let mut later = head.newest.clone();
        while later.sequence > head.anchor.sequence {
            let sequence = later.sequence - 1;
            // The pinned record is the one already compared with the anchor, not a second read.
            let envelope = (sequence != head.anchor.sequence)
                .then(|| self.read_checkpoint(sequence))
                .transpose()?;
            let digest = envelope
                .as_ref()
                .map_or(head.anchor.checkpoint_digest, |envelope| {
                    *blake3::hash(envelope).as_bytes()
                });
            if later.previous_checkpoint_digest != Some(digest) {
                return Err(Error::HistoryRolledBack);
            }
            let earlier = envelope.map_or_else(
                || Ok(head.pinned.clone()),
                |envelope| decode_checkpoint(&envelope),
            )?;
            if earlier.sequence != sequence
                || !same_store(&earlier, &later)
                || earlier.issued_at > later.issued_at
            {
                return Err(Error::HistoryCheckpointInvalid);
            }
            if admission
                .is_checkpoint_revoked(&digest)
                .map_err(|refusal| checkpoint_error(CheckpointError::RevocationLookup(refusal)))?
            {
                return Err(Error::HistoryCheckpointRevoked);
            }
            later = earlier;
        }
        Ok(())
    }

    /// The value `key` had in the newest checkpoint before `writing`'s that holds it, following
    /// the links down from that verified checkpoint.
    pub(super) fn value_before(
        &self,
        writing: &Writing<'_>,
        key: &[u8],
    ) -> Result<Option<[u8; 32]>, Error> {
        let mut later = writing.top.checkpoint().clone();
        while let Some(previous) = later.previous_checkpoint_digest {
            let envelope = self.read_checkpoint(later.sequence - 1)?;
            if *blake3::hash(&envelope).as_bytes() != previous {
                return Err(Error::HistoryRolledBack);
            }
            later = decode_checkpoint(&envelope)?;
            if let Some(value) = self.manifest_value(later.manifest_root, key)? {
                return Ok(Some(value));
            }
        }
        Ok(None)
    }

    /// Refuse a newer manifest that rewrites a history or a report's index, drops a tombstone,
    /// or drops a report or drops or changes one of its reference keys without its tombstone.
    fn check_extension(
        &self,
        pinned: Option<[u8; 32]>,
        newest: Option<[u8; 32]>,
    ) -> Result<(), Error> {
        let diff = self.manifest_diff(pinned, newest)?;
        for (key, (old, new)) in &diff.changed {
            match key[0] {
                PROFILE_SPACE => self.check_history_extends(key, *old, *new)?,
                REPORT_SPACE | TOMBSTONE_SPACE => return Err(Error::CheckpointSetShrunk),
                _ => {}
            }
        }
        for key in diff.removed.keys() {
            match key[0] {
                PROFILE_SPACE => return Err(not_append_only()),
                REPORT_SPACE => self.check_tombstoned_report(newest, &key[2..])?,
                TOMBSTONE_SPACE => return Err(Error::CheckpointSetShrunk),
                _ => {}
            }
        }
        for key in diff.changed.keys().chain(diff.removed.keys()) {
            if key[0] == REFERENCE_SPACE {
                // A reference key ends in the digest of its report.
                self.check_tombstoned_report(newest, &key[34..])?;
            }
        }
        Ok(())
    }

    fn check_history_extends(&self, key: &[u8], old: [u8; 32], new: [u8; 32]) -> Result<(), Error> {
        let mut profile = [0; 32];
        profile.copy_from_slice(&key[2..]);
        let old = self.listed_segment(profile, old)?;
        let new = self.listed_segment(profile, new)?;
        new.extends(&old, |digest| self.segment_bytes(profile, *digest))
    }

    fn check_tombstoned_report(
        &self,
        root: Option<[u8; 32]>,
        report_digest: &[u8],
    ) -> Result<(), Error> {
        let mut report = [0; 32];
        report.copy_from_slice(report_digest);
        let tombstone = tombstone_key(ConformanceArtifactKindV1::Report, &report);
        self.manifest_value(root, &tombstone)?
            .map(drop)
            .ok_or(Error::CheckpointSetShrunk)
    }

    /// The trust the store holds for the CTP1 policy `policy_object` and its predecessors, apart
    /// from the revocation nodes.
    fn stored_trust(&self, policy_object: [u8; 32]) -> Result<StoredTrust, Error> {
        let mut chain = Vec::new();
        let mut snapshots = BTreeMap::new();
        let mut roots = BTreeSet::new();
        let mut next = Some(policy_object);
        while let Some(name) = next {
            let kind = PublishedObjectKindV1::TrustPolicy;
            let bytes = self.read_object(
                PublishedObjectV1 { kind, name },
                MAX_CONFORMANCE_TRUST_POLICY_BYTES_V1,
            )?;
            let policy = decode_policy(&bytes)?;
            let kind = PublishedObjectKindV1::TrustSnapshot;
            let name = policy.trust_policy_snapshot_digest;
            let snapshot = self.read_object(
                PublishedObjectV1 { kind, name },
                MAX_TRUST_POLICY_SNAPSHOT_BYTES_V1,
            )?;
            snapshots.insert(name, snapshot);
            roots.extend(policy.revocation_set_root);
            next = policy.previous_policy_digest;
            chain.push(bytes);
        }
        chain.reverse();
        Ok(StoredTrust {
            chain,
            snapshots: snapshots.into_values().collect(),
            roots,
        })
    }

    /// Run `run` over the admission of `stored` under `pins`, which reads a revocation node only
    /// when the keep rule or a lookup needs it, and only once.
    ///
    /// A refusal is replaced by the fault of the stored revocation sets when they have one, or
    /// else by the first node read that failed. Either says more than the lookup that met it.
    fn admit_stored<T>(
        &self,
        stored: StoredTrust,
        pins: ConformanceTrustPinsV1,
        run: impl FnOnce(&ConformanceTrustAdmissionV1<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let reads = Recording {
            load: |digest: &[u8; 32]| {
                self.store.read(
                    &StoreEntryV1::RevocationNode(*digest),
                    MAX_STORE_MANIFEST_NODE_BYTES_V1,
                )
            },
            seen: RefCell::default(),
        };
        let load = |digest: &[u8; 32]| reads.node(digest).map(|bytes| bytes.map(Cow::into_owned));
        let failed = RefCell::new(None);
        let source = |digest: &[u8; 32]| {
            load(digest)
                .map_err(|error| {
                    failed.borrow_mut().get_or_insert(error);
                })
                .ok()
                .flatten()
        };
        let chain: Vec<&[u8]> = stored.chain.iter().map(Vec::as_slice).collect();
        let snapshots: Vec<&[u8]> = stored.snapshots.iter().map(Vec::as_slice).collect();
        ConformanceTrustAdmissionV1::from_node_source_v1(
            &chain,
            &snapshots,
            &source,
            &pins.operator_public_key,
            pins.anchor,
            pins.trusted_utc_second,
        )
        .map_err(Error::TrustBundle)
        .and_then(|admission| run(&admission))
        .map_err(|error| {
            let unread = failed.take().map(|error| {
                let error = ConformanceManifestErrorV1::Source(error);
                manifest_error(error, StoreEntryV1::RevocationNode)
            });
            revocation_nodes(stored.roots, load)
                .err()
                .or(unread)
                .unwrap_or(error)
        })
    }

    /// Run `use_checkpoint` over the newest checkpoint, verified in reader mode with `trust`, or
    /// with the trust the store holds for it and the pins of `trust`.
    pub(super) fn read_current<T>(
        &self,
        anchor: ConformanceHistoryAnchorV1,
        trust: ReadTrust<'_>,
        use_checkpoint: impl FnOnce(
            &ConformanceSignedHistoryCheckpointV1,
            &ConformanceTrustAdmissionV1<'_>,
        ) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let head = self.head(anchor, Mode::Reader)?;
        let checked = |admission: &ConformanceTrustAdmissionV1<'_>, second| {
            let top = self.check_head(&head, admission, second, Mode::Reader)?;
            use_checkpoint(&top, admission)
        };
        match trust {
            ReadTrust::Supplied(bundle) => {
                checked(&admission(bundle)?, bundle.pins.trusted_utc_second)
            }
            ReadTrust::Stored(pins) => {
                let stored = self.stored_trust(head.newest.current_trust_policy_object)?;
                self.admit_stored(stored, pins, |admission| {
                    checked(admission, pins.trusted_utc_second)
                })
            }
        }
    }

    /// Resolve the checkpoint a signing call builds on.
    pub(super) fn writing<'a>(&self, request: WriteRequest<'a>) -> Result<Writing<'a>, Error> {
        let head = self.head(request.anchor, Mode::Writer)?;
        let top = self.check_head(
            &head,
            request.admission,
            request.trusted_second,
            Mode::Writer,
        )?;
        Ok(Writing { request, top })
    }

    /// Sign the checkpoint after `writing` over `update`, then write `content`, the new manifest
    /// nodes and last the checkpoint, which commits them.
    ///
    /// A report index in `content` belongs to a report the manifest does not list, so a different
    /// stored one is replaced. Nothing is removed before the checkpoint is signed.
    pub(super) fn commit<R: KeyRegistrySigningPortV1>(
        &mut self,
        writing: &Writing<'_>,
        content: Vec<Content<'_>>,
        update: ConformanceManifestUpdateV1,
        signer: &mut HistorySignerV1<'_, R>,
    ) -> Result<ConformanceHistoryAnchorV1, Error> {
        let request = ConformanceHistoryCheckpointRequestV1 {
            predecessor: ConformanceHistoryPredecessorV1::After {
                checkpoint: &writing.top,
                anchor_digest: writing.request.anchor.checkpoint_digest,
            },
            manifest_root: update.root,
            offline_valid_through: writing.request.valid_through,
        };
        let next = sign_history_checkpoint_v1(
            request,
            writing.request.admission,
            writing.request.trusted_second,
            signer,
        )
        .map_err(checkpoint_error)?;
        let nodes = update
            .nodes
            .into_iter()
            .map(|(digest, bytes)| (StoreEntryV1::ManifestNode(digest), Cow::Owned(bytes)));
        for (entry, bytes) in content.into_iter().chain(nodes) {
            if matches!(entry, StoreEntryV1::ReportIndex(_)) {
                self.drop_unlisted_index(&entry, &bytes)?;
            }
            self.put(entry, &bytes)?;
        }
        let anchor = ConformanceHistoryAnchorV1::of(&next);
        let entry = StoreEntryV1::Checkpoint(anchor.sequence);
        match self.store.create(&entry, next.envelope())? {
            CreateOutcomeV1::Created => Ok(anchor),
            CreateOutcomeV1::AlreadyExists => Err(Error::HistoryCheckpointConflict),
        }
    }

    /// Run `operation` on the store manifest.
    fn manifest<T>(
        &self,
        operation: impl FnOnce(
            &ConformanceManifestTrieV1<'_, StoreNodes<'_, S>>,
        ) -> Result<T, ConformanceManifestErrorV1<Error>>,
    ) -> Result<T, Error> {
        let source = StoreNodes(&self.store);
        operation(&ConformanceManifestTrieV1 {
            kind: ConformanceManifestKindV1::StoreManifest,
            source: &source,
        })
        .map_err(|error| manifest_error(error, StoreEntryV1::ManifestNode))
    }

    pub(super) fn manifest_value(
        &self,
        root: Option<[u8; 32]>,
        key: &[u8],
    ) -> Result<Option<[u8; 32]>, Error> {
        self.manifest(|trie| trie.lookup(root, key))
    }

    pub(super) fn manifest_keys(
        &self,
        root: Option<[u8; 32]>,
        prefix: &[u8],
    ) -> Result<BTreeMap<Vec<u8>, [u8; 32]>, Error> {
        self.manifest(|trie| trie.enumerate(root, prefix))
    }

    fn manifest_diff(
        &self,
        old: Option<[u8; 32]>,
        new: Option<[u8; 32]>,
    ) -> Result<ConformanceManifestDiffV1, Error> {
        self.manifest(|trie| trie.diff(old, new))
    }

    pub(super) fn manifest_update(
        &self,
        root: Option<[u8; 32]>,
        inserts: &BTreeMap<Vec<u8>, [u8; 32]>,
        deletes: &BTreeSet<Vec<u8>>,
    ) -> Result<ConformanceManifestUpdateV1, Error> {
        self.manifest(|trie| trie.apply(root, inserts, deletes))
    }

    /// The stored bytes of a history segment a checkpoint binds.
    fn segment_bytes(
        &self,
        profile_digest: [u8; 32],
        record_digest: [u8; 32],
    ) -> Result<Vec<u8>, Error> {
        let entry = history_entry(profile_digest, record_digest);
        self.store
            .read(&entry, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?
            .ok_or(Error::CheckpointEntryMismatch(entry))
    }

    /// The history segment with this record digest and profile.
    fn listed_segment(
        &self,
        profile_digest: [u8; 32],
        record_digest: [u8; 32],
    ) -> Result<ConformanceHistorySegmentV1, Error> {
        let bytes = self.segment_bytes(profile_digest, record_digest)?;
        ConformanceHistorySegmentV1::from_canonical_cbor(&bytes)
            .ok()
            .filter(|segment| {
                segment.record_digest == record_digest && segment.profile_digest == profile_digest
            })
            .ok_or_else(|| {
                Error::CheckpointEntryMismatch(history_entry(profile_digest, record_digest))
            })
    }

    /// The history the manifest maps a profile to, with its newest segment.
    pub(super) fn listed_history(
        &self,
        root: Option<[u8; 32]>,
        profile_digest: [u8; 32],
    ) -> Result<Option<(ConformanceHistorySegmentV1, ConformanceHistoryV1)>, Error> {
        let Some(digest) = self.manifest_value(root, &profile_key(&profile_digest))? else {
            return Ok(None);
        };
        let newest = self.listed_segment(profile_digest, digest)?;
        let history = ConformanceHistoryV1::from_newest_segment(newest.clone(), |digest| {
            self.segment_bytes(profile_digest, *digest)
        })?;
        Ok(Some((newest, history)))
    }

    /// The CPI1 entry of a report whose record digest the manifest holds.
    pub(super) fn listed_index(
        &self,
        report_digest: [u8; 32],
        record_digest: [u8; 32],
    ) -> Result<ConformancePublicationIndexV1, Error> {
        let entry = StoreEntryV1::ReportIndex(report_digest);
        let bytes = self
            .store
            .read(&entry, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?
            .ok_or(Error::CheckpointEntryMismatch(entry))?;
        let index = ConformancePublicationIndexV1::from_canonical_cbor(&bytes)
            .map_err(Error::IndexInvalid)?;
        if index.record_digest == record_digest {
            Ok(index)
        } else {
            Err(Error::CheckpointEntryMismatch(entry))
        }
    }

    /// The tombstone the manifest holds for an artifact, or `None` when it holds none.
    pub(super) fn tombstone(
        &self,
        root: Option<[u8; 32]>,
        artifact_kind: ConformanceArtifactKindV1,
        artifact_digest: [u8; 32],
    ) -> Result<Option<ConformanceRemovalV1>, Error> {
        let key = tombstone_key(artifact_kind, &artifact_digest);
        let Some(record_digest) = self.manifest_value(root, &key)? else {
            return Ok(None);
        };
        let entry = StoreEntryV1::Removal {
            artifact_kind,
            artifact_digest,
        };
        self.store
            .read(&entry, MAX_CONFORMANCE_GOVERNANCE_RECORD_BYTES_V1)?
            .and_then(|bytes| ConformanceRemovalV1::from_canonical_cbor(&bytes).ok())
            .filter(|removal| removal.record_digest == record_digest)
            .map(Some)
            .ok_or(Error::CheckpointEntryMismatch(entry))
    }
}

/// The trust a reader judges the current checkpoint with.
#[derive(Clone, Copy)]
pub(super) enum ReadTrust<'a> {
    Stored(ConformanceTrustPinsV1),
    Supplied(&'a ConformanceTrustBundleV1<'a>),
}

const fn not_append_only() -> Error {
    Error::Governance(ConformanceGovernanceErrorV1::HistoryNotAppendOnly)
}

pub(super) fn decode_policy(bytes: &[u8]) -> Result<ConformanceTrustPolicyV1, Error> {
    ConformanceTrustPolicyV1::from_canonical_cbor(bytes)
        .map_err(|error| Error::TrustBundle(ConformanceTrustAdmissionErrorV1::Policy(error)))
}

#[cfg(test)]
mod tests {
    use super::{checkpoint_error, manifest_error, CheckpointError, Error, StoreEntryV1};
    use crate::{
        ConformanceGovernanceErrorV1, ConformanceKeyRefusalV1, ConformanceManifestErrorV1,
        ConformanceTrustAdmissionErrorV1,
    };
    use pos_core::KeyRegistryErrorV1;
    use pos_crypto::dsse::{DsseParseErrorV1, DsseSignatureErrorV1};

    #[test]
    fn each_checkpoint_refusal_has_its_publication_error() {
        let refusal = ConformanceKeyRefusalV1::Revoked;
        let signing = KeyRegistryErrorV1::SigningPurposeMismatch;
        for (error, expected) in [
            (
                CheckpointError::Envelope(DsseParseErrorV1::Malformed),
                Error::HistoryCheckpointInvalid,
            ),
            (
                CheckpointError::PayloadType,
                Error::HistoryCheckpointInvalid,
            ),
            (
                CheckpointError::Record(ConformanceGovernanceErrorV1::FieldOutOfBounds),
                Error::HistoryCheckpointInvalid,
            ),
            (
                CheckpointError::SnapshotBinding,
                Error::HistoryCheckpointInvalid,
            ),
            (
                CheckpointError::BeyondTrustPolicy,
                Error::HistoryCheckpointInvalid,
            ),
            (
                CheckpointError::IssuedInFuture,
                Error::HistoryCheckpointInvalid,
            ),
            (CheckpointError::NotPinned, Error::HistoryRolledBack),
            (
                CheckpointError::TrustPolicyNotOnChain,
                Error::HistoryRolledBack,
            ),
            (
                CheckpointError::SignerNotAdmitted(refusal),
                Error::HistoryCheckpointSignerNotAdmitted(refusal),
            ),
            (
                CheckpointError::Signature(DsseSignatureErrorV1::InvalidSignature),
                Error::HistoryCheckpointSignature,
            ),
            (
                CheckpointError::RevocationLookup(refusal),
                Error::TrustBundle(ConformanceTrustAdmissionErrorV1::RevocationSet),
            ),
            (CheckpointError::Revoked, Error::HistoryCheckpointRevoked),
            (CheckpointError::Stale, Error::HistoryCheckpointStale),
            (CheckpointError::Validity, Error::HistoryCheckpointValidity),
            (
                CheckpointError::Signing(signing),
                Error::HistoryCheckpointSigning(signing),
            ),
        ] {
            assert_eq!(checkpoint_error(error), expected, "{error:?}");
        }
    }

    #[test]
    fn each_manifest_refusal_has_its_publication_error() {
        let node = StoreEntryV1::ManifestNode([1; 32]);
        for (error, expected) in [
            (
                ConformanceManifestErrorV1::Source(Error::InputTooLarge),
                Error::ManifestNodeInvalid,
            ),
            (
                ConformanceManifestErrorV1::Source(Error::StoreRead),
                Error::StoreRead,
            ),
            (
                ConformanceManifestErrorV1::NodeInvalid,
                Error::ManifestNodeInvalid,
            ),
            (
                ConformanceManifestErrorV1::EntryInvalid,
                Error::ManifestNodeInvalid,
            ),
            (
                ConformanceManifestErrorV1::NodeMismatch([1; 32]),
                Error::CheckpointEntryMismatch(node),
            ),
        ] {
            assert_eq!(manifest_error(error, StoreEntryV1::ManifestNode), expected);
        }
    }
}
