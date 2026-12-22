//! The evaluator/report trust seam of ADR-062 Revision 8 section 5.2, in two steps.
//!
//! The owner decisions of 2026-10-30 (`ADR-062_R8_Report_Attestation_Binding`) split the seam:
//! key admission before the signature check, which sees nothing but the role and the key id,
//! and artifact revocation after the embedded CNR1 report is parsed, which sees the report digest
//! and the evaluator binary digest from that report. Slice G1 (#1236) defined the two port steps;
//! slice G2 (#1237) implements them in [`ConformanceTrustAdmissionV1`] over a
//! [`ConformanceTrustPolicyV1`] (CTP1) chain bound to the TPS1 snapshot it extends.
//!
//! The admission is built from bytes only: the CTP1 chain, the TPS1 snapshot, the nodes of the
//! chain's revocation sets, the pinned operator key and a trusted UTC second. Air-Gapped
//! verification passes the bundled files; nothing here contacts a network or an online
//! transparency service.

use crate::conformance_store_manifest::{
    ConformanceManifestKindV1, ConformanceManifestTrieV1, ManifestNodeSourceV1,
    MAX_STORE_MANIFEST_NODE_BYTES_V1,
};
use crate::conformance_trust_policy::{
    ConformanceTrustPolicyContractErrorV1, ConformanceTrustPolicyV1,
};
use crate::trust_policy_snapshot::{TrustPolicySnapshotContractErrorV1, TrustPolicySnapshotV1};
use ed25519_dalek::VerifyingKey;
use pos_crypto::dsse::key_id_v1;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::convert::Infallible;

/// Declares each trust role together with the CTP1 root list it selects, so the role enum,
/// [`ConformanceTrustRoleV1::ALL`] and [`ConformanceTrustPolicyV1::roots`] cannot drift apart.
macro_rules! conformance_trust_roles {
    ($($(#[doc = $doc:literal])+ $role:ident => $roots:ident,)+) => {
        /// The purpose a conformance key is admitted for. CTP1 keeps a separate root list per
        /// role.
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
        pub enum ConformanceTrustRoleV1 {
            $($(#[doc = $doc])+ $role,)+
        }

        impl ConformanceTrustRoleV1 {
            /// Every role, in the order of the CTP1 root lists.
            pub const ALL: [Self; [$(Self::$role),+].len()] = [$(Self::$role),+];
        }

        impl ConformanceTrustPolicyV1 {
            /// The roots of `role`.
            #[must_use]
            pub fn roots(&self, role: ConformanceTrustRoleV1) -> &[[u8; 32]] {
                // Naming a list twice in this pattern does not compile.
                let Self { $($roots,)+ .. } = self;
                match role {
                    $(ConformanceTrustRoleV1::$role => $roots,)+
                }
            }
        }
    };
}

conformance_trust_roles! {
    /// Signs conformance evaluator releases (`KeyRoleV1::ConformanceEvaluatorSigning`).
    EvaluatorRelease => evaluator_release_roots,
    /// Signs conformance-report attestations (`KeyRoleV1::ConformanceReportSigning`).
    ReportSigning => report_signing_roots,
    /// Signs publication-history checkpoints (`KeyRoleV1::ConformanceHistorySigning`).
    HistorySigning => history_signing_roots,
    /// Signs trap-reproduction attestations.
    TrapReproduction => trap_reproduction_roots,
    /// Signs non-interference evidence.
    NonInterferenceEvidence => non_interference_evidence_roots,
}

/// What one entry of a CTP1 revocation set revokes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ConformanceRevocationKindV1 {
    /// A conformance signing key id.
    KeyId = 0,
    /// An evaluator binary digest.
    EvaluatorBinary = 1,
    /// A CNR1 report digest.
    Report = 2,
    /// The digest of a forged publication-history checkpoint.
    Checkpoint = 3,
}

/// The revocation-set key of `digest`: the space byte 4, the kind, then the digest.
///
/// The value of every entry is 32 zero bytes.
#[must_use]
pub fn conformance_revocation_key_v1(
    kind: ConformanceRevocationKindV1,
    digest: &[u8; 32],
) -> Vec<u8> {
    let mut key = vec![4, kind as u8];
    key.extend_from_slice(digest);
    key
}

/// Why a conformance signing key was not admitted.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ConformanceKeyRefusalV1 {
    /// No root of the policy has this key id.
    UnknownRoot,
    /// The key is a root for another role.
    RoleMismatch,
    /// The key is revoked.
    Revoked,
    /// The policy chain went back to a lower epoch or dropped a revocation.
    RolledBack,
    /// The policy is past its offline-valid-through position.
    SnapshotStale,
    /// No policy of the chain has the named digest.
    PolicyNotOnChain,
    /// A node a lookup needs in the current revocation set is missing or invalid.
    RevocationSet,
}

/// Why the trust cannot answer a question about a key or a digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TrustFault {
    RolledBack,
    SnapshotStale,
    RevocationSet,
}

impl From<TrustFault> for ConformanceKeyRefusalV1 {
    fn from(fault: TrustFault) -> Self {
        match fault {
            TrustFault::RolledBack => Self::RolledBack,
            TrustFault::SnapshotStale => Self::SnapshotStale,
            TrustFault::RevocationSet => Self::RevocationSet,
        }
    }
}

impl From<TrustFault> for ConformanceArtifactRefusalV1 {
    fn from(fault: TrustFault) -> Self {
        match fault {
            TrustFault::RolledBack => Self::RolledBack,
            TrustFault::SnapshotStale => Self::SnapshotStale,
            TrustFault::RevocationSet => Self::RevocationSet,
        }
    }
}

/// Why an attested artifact was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ConformanceArtifactRefusalV1 {
    /// The CNR1 report digest is revoked.
    RevokedReport,
    /// The evaluator binary digest is revoked.
    RevokedEvaluatorBinary,
    /// The policy chain went back to a lower epoch or dropped a revocation.
    RolledBack,
    /// The policy is past its offline-valid-through position.
    SnapshotStale,
    /// A node a lookup needs in the current revocation set is missing or invalid.
    RevocationSet,
}

/// The two trust steps of report-attestation verification.
pub trait ConformanceTrustAdmissionPortV1 {
    /// Admit `key_id` for `role` and resolve it to its verifying key.
    ///
    /// # Errors
    /// Returns the closed refusal when the key is not admitted for `role`.
    fn admit_key(
        &self,
        role: ConformanceTrustRoleV1,
        key_id: &[u8; 32],
    ) -> Result<VerifyingKey, ConformanceKeyRefusalV1>;

    /// Refuse a revoked CNR1 report digest or evaluator binary digest.
    ///
    /// # Errors
    /// Returns the closed refusal when either digest is revoked.
    fn check_artifact_revocation(
        &self,
        report_digest: &[u8; 32],
        evaluator_binary_digest: &[u8; 32],
    ) -> Result<(), ConformanceArtifactRefusalV1>;
}

/// Why a CTP1 chain and its TPS1 snapshot could not be loaded as a trust admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ConformanceTrustAdmissionErrorV1 {
    /// The pinned operator key is not an Ed25519 verifying key.
    #[error("the pinned CTP1 operator key is invalid")]
    OperatorKey,
    /// A CTP1 record is not a valid canonical record.
    #[error("a CTP1 record is invalid: {0}")]
    Policy(ConformanceTrustPolicyContractErrorV1),
    /// A CTP1 operator signature does not verify under the pinned operator key.
    #[error("a CTP1 operator signature does not verify")]
    OperatorSignature,
    /// A CTP1 record names the key that signs it as the next operator key.
    #[error("a CTP1 record hands the operator key over to itself")]
    OperatorHandover,
    /// A CTP1 record lists the pinned operator key, or the key that signs it, as a root.
    #[error("a CTP1 record lists the operator key as a root")]
    OperatorKeyRoot,
    /// The TPS1 snapshot is not a valid canonical record.
    #[error("the TPS1 snapshot is invalid: {0}")]
    Snapshot(TrustPolicySnapshotContractErrorV1),
    /// The CTP1 chain is empty.
    #[error("the CTP1 chain is empty")]
    EmptyChain,
    /// The current CTP1 record stays valid for longer than its TPS1 snapshot.
    #[error("the current CTP1 record outlives its TPS1 snapshot")]
    PolicyOutlivesSnapshot,
    /// The current CTP1 record does not extend the supplied TPS1 snapshot.
    #[error("the current CTP1 record does not extend the TPS1 snapshot")]
    SnapshotBinding,
    /// Revocation nodes conflict, or one the keep rule reads is missing or invalid.
    #[error("a CTP1 revocation set is missing a node or holds an invalid one")]
    RevocationSet,
}

/// The caller-pinned anti-rollback high-water mark: the newest CTP1 policy the host already
/// accepted, by epoch and by the BLAKE3 digest of its exact bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConformanceTrustAnchorV1 {
    /// The pinned policy's epoch, the lowest epoch a supplied chain may end at.
    pub epoch: u64,
    /// The BLAKE3 digest of the pinned policy's exact CTP1 bytes.
    pub policy_digest: [u8; 32],
}

/// The TPS1 `revoked_key_ids` entry that revokes this conformance key id.
///
/// It is `ckr1-` plus the 64 lowercase hexadecimal characters of the DSSE key id. Only this
/// form revokes a conformance key; a bare, uppercase or Plugin-prefixed entry does not.
#[must_use]
pub fn conformance_revoked_key_id_v1(key_id: &[u8; 32]) -> String {
    format!(
        "{}{}",
        crate::CONFORMANCE_REVOKED_KEY_ID_PREFIX_V1,
        crate::hex_digest(key_id)
    )
}

/// A CTP1 policy and the BLAKE3 digest of its exact bytes.
type ChainLink = (ConformanceTrustPolicyV1, [u8; 32]);

/// The revocation-set nodes a caller lends, by the record digest each one ends with.
#[derive(Clone, Debug, Eq, PartialEq)]
struct RevocationNodes<'a>(BTreeMap<[u8; 32], &'a [u8]>);

impl<'a> RevocationNodes<'a> {
    /// Index `nodes`, or `None` when two different byte strings carry one digest. A string
    /// larger than a node may be is left out.
    fn new(nodes: &[&'a [u8]]) -> Option<Self> {
        let mut index = BTreeMap::new();
        for &bytes in nodes {
            if bytes.len() > MAX_STORE_MANIFEST_NODE_BYTES_V1 {
                continue;
            }
            if let Some(digest) = bytes.last_chunk() {
                if index
                    .insert(*digest, bytes)
                    .is_some_and(|other| other != bytes)
                {
                    return None;
                }
            }
        }
        Some(Self(index))
    }

    const fn sets(&self) -> ConformanceManifestTrieV1<'_, Self> {
        ConformanceManifestTrieV1 {
            kind: ConformanceManifestKindV1::RevocationSet,
            source: self,
        }
    }
}

impl ManifestNodeSourceV1 for RevocationNodes<'_> {
    type Error = Infallible;

    fn node(&self, digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Self::Error> {
        Ok(self.0.get(digest).map(|bytes| Cow::Borrowed(*bytes)))
    }
}

/// The CTP1 implementation of [`ConformanceTrustAdmissionPortV1`].
///
/// It borrows the revocation nodes. A node is validated when a lookup or the keep rule reads it,
/// not when the chain is loaded.
///
/// The chain runs from older to newer policies and must contain the caller-pinned
/// [`ConformanceTrustAnchorV1`] policy at its epoch, so a chain whose newest policy is below the
/// mark, or that skips the pinned policy, is [`ConformanceKeyRefusalV1::RolledBack`]. Along the
/// chain each policy must name the BLAKE3 digest of its predecessor's exact bytes as
/// `previous_policy_digest`, have a strictly greater epoch and keep every revocation of its
/// predecessor; otherwise every key is refused as `RolledBack`.
///
/// The pinned operator key signs the pinned policy. Each later policy is signed by the next key
/// its predecessor names, or else by its predecessor's key. Policies before the pinned one are
/// authenticated by those links alone. A chain without the pinned policy, or with a broken link,
/// refuses every key and its signatures are not examined.
///
/// A CTP1 policy only adds restrictions to the TPS1 snapshot it extends: when the trusted UTC
/// second is not before the `offline_valid_through` of the current CTP1 policy or of that TPS1,
/// every key is refused as [`ConformanceKeyRefusalV1::SnapshotStale`], and a key whose DSSE key
/// id is in the TPS1 `revoked_key_ids` as [`conformance_revoked_key_id_v1`] writes it
/// (`ckr1-` plus 64 lowercase hexadecimal characters) is refused as
/// [`ConformanceKeyRefusalV1::Revoked`] like a key id the current CTP1 revocation set holds, even
/// when a CTP1 lists it as a root. Among the other keys of a standing policy, a root of another
/// role is [`ConformanceKeyRefusalV1::RoleMismatch`] and any other key is
/// [`ConformanceKeyRefusalV1::UnknownRoot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceTrustAdmissionV1<'a> {
    current: ChainLink,
    earlier: Vec<ChainLink>,
    nodes: RevocationNodes<'a>,
    snapshot_revoked_key_ids: Vec<[u8; 32]>,
    snapshot_valid_through: String,
    standing: Result<(), TrustFault>,
}

impl<'a> ConformanceTrustAdmissionV1<'a> {
    /// Load a CTP1 chain (oldest first, current last), the TPS1 snapshot the current policy
    /// extends and the nodes of the chain's revocation sets, in any order.
    ///
    /// Hosts pin the same deployment-operator key as for TPS1. The TPS1 snapshot is decoded
    /// structurally and bound by the BLAKE3 digest of its exact bytes, which the current CTP1
    /// names under its operator signature; its own signature stays with the ADR-058 preflight.
    /// From it the admission inherits the revoked key ids and the `offline_valid_through` bound
    /// (an unreadable bound is stale). Nothing is fetched: Air-Gapped hosts pass the bundled
    /// files.
    ///
    /// # Errors
    /// Returns the closed [`ConformanceTrustAdmissionErrorV1`] of the first failing check.
    pub fn from_chain_v1(
        chain: &[&[u8]],
        trust_policy_snapshot: &[u8],
        revocation_nodes: &[&'a [u8]],
        operator_public_key: &[u8; 32],
        anchor: ConformanceTrustAnchorV1,
        trusted_utc_second: i64,
    ) -> Result<Self, ConformanceTrustAdmissionErrorV1> {
        let operator_key = VerifyingKey::from_bytes(operator_public_key)
            .map_err(|_| ConformanceTrustAdmissionErrorV1::OperatorKey)?;
        let (mut policies, anchored) = authenticate(chain, anchor, &operator_key)?;
        let snapshot = TrustPolicySnapshotV1::from_canonical_cbor(trust_policy_snapshot)
            .map_err(ConformanceTrustAdmissionErrorV1::Snapshot)?;
        let nodes = RevocationNodes::new(revocation_nodes)
            .ok_or(ConformanceTrustAdmissionErrorV1::RevocationSet)?;
        let rolled_back = rolls_back(&policies, &nodes, anchored)?;
        let current = policies
            .pop()
            .ok_or(ConformanceTrustAdmissionErrorV1::EmptyChain)?;
        check_snapshot(&current.0, trust_policy_snapshot, &snapshot)?;
        let standing = standing_at(
            rolled_back,
            [
                &current.0.offline_valid_through,
                &snapshot.offline_valid_through,
            ],
            trusted_utc_second,
        );
        let snapshot_revoked_key_ids = snapshot
            .revoked_key_ids
            .iter()
            .filter_map(|key_id| {
                key_id
                    .strip_prefix(crate::CONFORMANCE_REVOKED_KEY_ID_PREFIX_V1)
                    .and_then(crate::decode_hex_digest)
            })
            .collect();
        Ok(Self {
            current,
            earlier: policies,
            nodes,
            snapshot_revoked_key_ids,
            snapshot_valid_through: snapshot.offline_valid_through,
            standing,
        })
    }

    /// The current CTP1 policy.
    #[must_use]
    pub const fn policy(&self) -> &ConformanceTrustPolicyV1 {
        &self.current.0
    }

    /// Whether the chain still stands at `trusted_utc_second`, which may be later than the
    /// second the admission was loaded at.
    ///
    /// # Errors
    /// Returns the refusal of a chain that was rolled back, or
    /// [`ConformanceKeyRefusalV1::SnapshotStale`] when the second is not before the
    /// `offline_valid_through` of the current CTP1 policy or of the TPS1 snapshot.
    pub fn check_standing_at(
        &self,
        trusted_utc_second: i64,
    ) -> Result<(), ConformanceKeyRefusalV1> {
        self.standing?;
        let bounds = [
            self.current.0.offline_valid_through.as_str(),
            self.snapshot_valid_through.as_str(),
        ];
        Ok(standing_at(false, bounds, trusted_utc_second)?)
    }

    /// The BLAKE3 digest of the current CTP1 policy's exact bytes, whether or not the chain
    /// stands.
    #[must_use]
    pub const fn policy_digest(&self) -> [u8; 32] {
        self.current.1
    }

    /// The CTP1 policy of a standing chain whose exact bytes have the BLAKE3 digest
    /// `policy_digest`. Standing is that of the load second; see [`Self::check_standing_at`].
    #[must_use]
    pub fn policy_at(&self, policy_digest: &[u8; 32]) -> Option<&ConformanceTrustPolicyV1> {
        self.standing.ok()?;
        self.earlier
            .iter()
            .chain([&self.current])
            .find(|(_, digest)| digest == policy_digest)
            .map(|(policy, _)| policy)
    }

    /// Admit `key_id` for `role` with the roots of the chain's policy named `policy_digest`, the
    /// BLAKE3 digest of its exact bytes: trust at publication time, revocation now.
    ///
    /// The chain's standing and the current revocations apply as in `admit_key`.
    ///
    /// # Errors
    /// Returns the closed refusal when the key is not admitted, or
    /// [`ConformanceKeyRefusalV1::PolicyNotOnChain`] for a digest the chain does not hold.
    pub fn admit_key_at(
        &self,
        policy_digest: &[u8; 32],
        role: ConformanceTrustRoleV1,
        key_id: &[u8; 32],
    ) -> Result<VerifyingKey, ConformanceKeyRefusalV1> {
        self.standing?;
        let policy = self
            .policy_at(policy_digest)
            .ok_or(ConformanceKeyRefusalV1::PolicyNotOnChain)?;
        self.admit_root(policy, role, key_id)
    }

    /// Admit `key_id` for `role` as it stood when the policy named `policy_digest` was issued:
    /// a root of that policy that its own revocation set does not list.
    ///
    /// Later revocations, including those of the TPS1 snapshot, are not read.
    ///
    /// # Errors
    /// Returns the closed refusal when the key was not admitted, or
    /// [`ConformanceKeyRefusalV1::PolicyNotOnChain`] for a digest the chain does not hold.
    pub fn admit_key_issued_v1(
        &self,
        policy_digest: &[u8; 32],
        role: ConformanceTrustRoleV1,
        key_id: &[u8; 32],
    ) -> Result<VerifyingKey, ConformanceKeyRefusalV1> {
        self.standing?;
        let policy = self
            .policy_at(policy_digest)
            .ok_or(ConformanceKeyRefusalV1::PolicyNotOnChain)?;
        let key = root_of(policy, role, key_id)?;
        let set = policy.revocation_set_root;
        if self.listed(set, ConformanceRevocationKindV1::KeyId, key_id)? {
            return Err(ConformanceKeyRefusalV1::Revoked);
        }
        Ok(key)
    }

    /// Whether the current revocation set lists the checkpoint with this digest.
    ///
    /// # Errors
    /// Returns the refusal of a chain that does not stand, or
    /// [`ConformanceKeyRefusalV1::RevocationSet`] when the set cannot be read.
    pub fn is_checkpoint_revoked(
        &self,
        checkpoint_digest: &[u8; 32],
    ) -> Result<bool, ConformanceKeyRefusalV1> {
        self.standing?;
        Ok(self.revokes(ConformanceRevocationKindV1::Checkpoint, checkpoint_digest)?)
    }

    /// Look `digest` up in the current revocation set, reading only the nodes on its path.
    fn revokes(
        &self,
        kind: ConformanceRevocationKindV1,
        digest: &[u8; 32],
    ) -> Result<bool, TrustFault> {
        self.listed(self.current.0.revocation_set_root, kind, digest)
    }

    /// Look `digest` up in the revocation set with root `set`.
    fn listed(
        &self,
        set: Option<[u8; 32]>,
        kind: ConformanceRevocationKindV1,
        digest: &[u8; 32],
    ) -> Result<bool, TrustFault> {
        self.nodes
            .sets()
            .lookup(set, &conformance_revocation_key_v1(kind, digest))
            .map(|value| value.is_some())
            .map_err(|_| TrustFault::RevocationSet)
    }

    /// Refuse `digest` with `refusal` when the current revocation set holds it.
    fn refuse_revoked(
        &self,
        kind: ConformanceRevocationKindV1,
        digest: &[u8; 32],
        refusal: ConformanceArtifactRefusalV1,
    ) -> Result<(), ConformanceArtifactRefusalV1> {
        if self.revokes(kind, digest)? {
            Err(refusal)
        } else {
            Ok(())
        }
    }

    fn admit_root(
        &self,
        policy: &ConformanceTrustPolicyV1,
        role: ConformanceTrustRoleV1,
        key_id: &[u8; 32],
    ) -> Result<VerifyingKey, ConformanceKeyRefusalV1> {
        if self.snapshot_revoked_key_ids.contains(key_id)
            || self.revokes(ConformanceRevocationKindV1::KeyId, key_id)?
        {
            return Err(ConformanceKeyRefusalV1::Revoked);
        }
        root_of(policy, role, key_id)
    }
}

/// The key with `key_id` among the roots `policy` lists for `role`.
fn root_of(
    policy: &ConformanceTrustPolicyV1,
    role: ConformanceTrustRoleV1,
    key_id: &[u8; 32],
) -> Result<VerifyingKey, ConformanceKeyRefusalV1> {
    let root = |role| {
        policy
            .roots(role)
            .iter()
            .filter_map(|key| VerifyingKey::from_bytes(key).ok())
            .find(|key| key_id_v1(key) == *key_id)
    };
    root(role).ok_or_else(|| {
        if ConformanceTrustRoleV1::ALL
            .into_iter()
            .any(|other| root(other).is_some())
        {
            ConformanceKeyRefusalV1::RoleMismatch
        } else {
            ConformanceKeyRefusalV1::UnknownRoot
        }
    })
}

/// Why CTP1 pins do not fit the pinned checkpoint's policy chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ConformanceTrustPinErrorV1 {
    /// The pinned operator key is not an Ed25519 verifying key.
    #[error("the pinned CTP1 operator key is invalid")]
    OperatorKey,
    /// A CTP1 record is not a valid canonical record.
    #[error("a CTP1 record is invalid: {0}")]
    Policy(ConformanceTrustPolicyContractErrorV1),
    /// A record does not link to its predecessor with a greater epoch.
    #[error("the CTP1 chain is broken")]
    BrokenChain,
    /// The anchor policy is neither the checkpoint's policy nor an ancestor of it.
    #[error("the CTP1 anchor is not at or before the pinned checkpoint's policy")]
    AnchorNotOnChain,
    /// The pinned operator key does not sign the anchor policy.
    #[error("the pinned operator key does not sign the CTP1 anchor policy")]
    AnchorSignature,
    /// A record from the anchor on breaks the signer rules, or a record lists an operator key as
    /// a root.
    #[error("the CTP1 chain breaks the operator signer rules: {0}")]
    Signer(ConformanceTrustAdmissionErrorV1),
}

/// Check that CTP1 pins may be used with a pinned publication checkpoint.
///
/// `chain` runs oldest first and ends with the policy that checkpoint names. The anchor must be
/// that policy or an ancestor of it by links, and the pinned operator key must sign the anchor.
/// Every record from the anchor on must follow the signer and handover rules of
/// [`ConformanceTrustAdmissionV1::from_chain_v1`], and no record may list an operator key as a
/// root.
///
/// # Errors
/// Returns the closed [`ConformanceTrustPinErrorV1`] of the first failing check.
pub fn check_conformance_trust_pins_v1(
    chain: &[&[u8]],
    operator_public_key: &[u8; 32],
    anchor: ConformanceTrustAnchorV1,
) -> Result<(), ConformanceTrustPinErrorV1> {
    let operator_key = VerifyingKey::from_bytes(operator_public_key)
        .map_err(|_| ConformanceTrustPinErrorV1::OperatorKey)?;
    let policies = decode_chain(chain).map_err(ConformanceTrustPinErrorV1::Policy)?;
    if !policies
        .windows(2)
        .all(|pair| extends(&pair[0], &pair[1].0))
    {
        return Err(ConformanceTrustPinErrorV1::BrokenChain);
    }
    let start = policies
        .iter()
        .position(|link| is_anchor(link, anchor))
        .ok_or(ConformanceTrustPinErrorV1::AnchorNotOnChain)?;
    if !policies[start].0.has_operator_signature(&operator_key) {
        return Err(ConformanceTrustPinErrorV1::AnchorSignature);
    }
    check_signers(&policies, start, start + 1, &operator_key)
        .map_err(ConformanceTrustPinErrorV1::Signer)
}

/// Decode a chain and check the signer rules of one that is linked and holds the anchor, which
/// the returned flag says.
fn authenticate(
    chain: &[&[u8]],
    anchor: ConformanceTrustAnchorV1,
    operator_key: &VerifyingKey,
) -> Result<(Vec<ChainLink>, bool), ConformanceTrustAdmissionErrorV1> {
    let policies = decode_chain(chain).map_err(ConformanceTrustAdmissionErrorV1::Policy)?;
    if policies.is_empty() {
        return Err(ConformanceTrustAdmissionErrorV1::EmptyChain);
    }
    let anchored = policies
        .iter()
        .position(|link| is_anchor(link, anchor))
        .filter(|_| {
            policies
                .windows(2)
                .all(|pair| extends(&pair[0], &pair[1].0))
        });
    if let Some(start) = anchored {
        check_signers(&policies, start, start, operator_key)?;
    }
    Ok((policies, anchored.is_some()))
}

/// Whether the chain is rolled back: it is not `anchored`, or a policy drops a revocation of its
/// predecessor.
fn rolls_back(
    policies: &[ChainLink],
    nodes: &RevocationNodes<'_>,
    anchored: bool,
) -> Result<bool, ConformanceTrustAdmissionErrorV1> {
    let mut rolled_back = !anchored;
    if anchored {
        for pair in policies.windows(2) {
            let change = nodes
                .sets()
                .diff(pair[0].0.revocation_set_root, pair[1].0.revocation_set_root)
                .map_err(|_| ConformanceTrustAdmissionErrorV1::RevocationSet)?;
            rolled_back |= !change.removed.is_empty();
        }
    }
    Ok(rolled_back)
}

/// Refuse a current policy that does not bind these snapshot bytes, or that outlives them.
fn check_snapshot(
    policy: &ConformanceTrustPolicyV1,
    bytes: &[u8],
    snapshot: &TrustPolicySnapshotV1,
) -> Result<(), ConformanceTrustAdmissionErrorV1> {
    if policy.trust_policy_snapshot_digest != *blake3::hash(bytes).as_bytes() {
        Err(ConformanceTrustAdmissionErrorV1::SnapshotBinding)
    } else if outlives(
        &policy.offline_valid_through,
        &snapshot.offline_valid_through,
    ) {
        Err(ConformanceTrustAdmissionErrorV1::PolicyOutlivesSnapshot)
    } else {
        Ok(())
    }
}

/// Whether a policy valid through `policy` outlives a snapshot valid through `snapshot`. An
/// unreadable bound is left to the standing check, which refuses it.
fn outlives(policy: &str, snapshot: &str) -> bool {
    let instant = |bound| crate::parse_offline_valid_through_v1(bound).ok();
    instant(policy)
        .zip(instant(snapshot))
        .is_some_and(|(policy, snapshot)| policy > snapshot)
}

/// The standing of a chain at `trusted_utc_second`, given the offline-valid-through bounds that
/// apply to it. An unreadable bound is stale.
fn standing_at(
    rolled_back: bool,
    bounds: [&str; 2],
    trusted_utc_second: i64,
) -> Result<(), TrustFault> {
    let valid = |bound: &str| {
        crate::parse_offline_valid_through_v1(bound)
            .is_ok_and(|valid_through| trusted_utc_second < valid_through)
    };
    if rolled_back {
        Err(TrustFault::RolledBack)
    } else if bounds.into_iter().all(valid) {
        Ok(())
    } else {
        Err(TrustFault::SnapshotStale)
    }
}

fn decode_chain(chain: &[&[u8]]) -> Result<Vec<ChainLink>, ConformanceTrustPolicyContractErrorV1> {
    chain
        .iter()
        .map(|bytes| {
            ConformanceTrustPolicyV1::from_canonical_cbor(bytes)
                .map(|policy| (policy, *blake3::hash(bytes).as_bytes()))
        })
        .collect()
}

fn is_anchor((policy, digest): &ChainLink, anchor: ConformanceTrustAnchorV1) -> bool {
    policy.epoch == anchor.epoch && *digest == anchor.policy_digest
}

/// Check the signer rules from `start`, which the pinned key signs, and that no record of the
/// chain lists an operator key as a root. Signatures before `verify_from` are already verified.
fn check_signers(
    policies: &[ChainLink],
    start: usize,
    verify_from: usize,
    operator_key: &VerifyingKey,
) -> Result<(), ConformanceTrustAdmissionErrorV1> {
    let mut signer = *operator_key.as_bytes();
    let mut next = None;
    for (index, (policy, _)) in policies.iter().enumerate() {
        if index > start {
            signer = next.unwrap_or(signer);
        }
        next = policy.next_operator_public_key;
        if index >= start {
            if index >= verify_from
                && !VerifyingKey::from_bytes(&signer)
                    .is_ok_and(|key| policy.has_operator_signature(&key))
            {
                return Err(ConformanceTrustAdmissionErrorV1::OperatorSignature);
            }
            if next == Some(signer) {
                return Err(ConformanceTrustAdmissionErrorV1::OperatorHandover);
            }
        }
        if policy.holds_root(operator_key.as_bytes()) || policy.holds_root(&signer) {
            return Err(ConformanceTrustAdmissionErrorV1::OperatorKeyRoot);
        }
    }
    Ok(())
}

/// Whether `next` extends `previous`: it links to those bytes and raises the epoch.
fn extends((previous, previous_digest): &ChainLink, next: &ConformanceTrustPolicyV1) -> bool {
    next.previous_policy_digest == Some(*previous_digest) && next.epoch > previous.epoch
}

impl ConformanceTrustAdmissionPortV1 for ConformanceTrustAdmissionV1<'_> {
    fn admit_key(
        &self,
        role: ConformanceTrustRoleV1,
        key_id: &[u8; 32],
    ) -> Result<VerifyingKey, ConformanceKeyRefusalV1> {
        self.standing?;
        self.admit_root(self.policy(), role, key_id)
    }

    fn check_artifact_revocation(
        &self,
        report_digest: &[u8; 32],
        evaluator_binary_digest: &[u8; 32],
    ) -> Result<(), ConformanceArtifactRefusalV1> {
        self.standing?;
        self.refuse_revoked(
            ConformanceRevocationKindV1::Report,
            report_digest,
            ConformanceArtifactRefusalV1::RevokedReport,
        )?;
        self.refuse_revoked(
            ConformanceRevocationKindV1::EvaluatorBinary,
            evaluator_binary_digest,
            ConformanceArtifactRefusalV1::RevokedEvaluatorBinary,
        )
    }
}
