//! Gateway execution-mode profiles (ADR-134).
//!
//! A Gateway execution-mode profile (GMP1) is the release-compiled, reviewed
//! declaration of the serving mode of one Gateway process and its store:
//! `gateway-mode-local-v1` or `gateway-mode-air-gapped-v1`. A binding is
//! *composition-verified*: `serve --profile` selects it, the startup
//! predicates check the composed listeners, network grants and ledger source
//! against it, and the store records it with a `binding_epoch`. It is never an
//! ADR-104 EPF1, a qualification, a reproducibility claim or a registration
//! authority.
//!
//! The only public items are the closed [`GatewayModeProfileIdV1`], the
//! operator inputs ([`GatewayNetworkGrantV1`], [`GatewayServeCompositionV1`]),
//! the store lock, the typed error, and the opaque [`GatewayModeBindingV1`]
//! handle, which only [`bind_gateway_mode_v1`] returns. A downstream crate can
//! neither construct a handle nor read bytes from it:
//!
//! ```compile_fail,E0451
//! let _handle = piglor_gateway::mode_profile::GatewayModeBindingV1 {
//!     profile: unimplemented!(),
//!     composition: unimplemented!(),
//!     binding_epoch: unimplemented!(),
//!     stale: Default::default(),
//!     closure: None,
//! };
//! ```
//!
//! ```compile_fail,E0624
//! fn digest(handle: &piglor_gateway::mode_profile::GatewayModeBindingV1) {
//!     let _bytes = handle.revision_input();
//! }
//! ```

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod declaration;
mod gmp1;
mod no_route;
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;

pub use no_route::{
    check_air_gapped_no_route_v1, AirGappedHostFactV1, AirGappedHostFactsV1,
    AirGappedNoRouteDenialV1,
};

use std::{
    collections::BTreeSet,
    ffi::OsString,
    fmt,
    net::SocketAddr,
    num::NonZeroU64,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use crate::bundle_closure::{verify_bundle_closure, BundleClosureErrorV1, VerifiedBundleClosureV1};
use crate::origin_check::ListedHostV1;
use ciborium::Value;
use pos_core::{
    AuthorityPersistencePortV1, GatewayModeBindingHostV1, GatewayModeBindingPortV1,
    GatewayModeBindingRecordV1, GatewayModeMigrationPermitV1, GatewayModeProfileRefV1,
};
use pos_runtime::ErasureExecutionHostV1;

use gmp1::{
    Gmp1RecordV1, AIR_GAPPED_MODE_PROFILE_ID, AIR_GAPPED_NO_ROUTE, BUNDLE_CLOSURE_VERIFIED,
    LOCAL_MODE_PROFILE_ID,
};

mod compiled {
    include!(concat!(env!("OUT_DIR"), "/gateway_mode_profiles.rs"));
}

/// The Principal network capability (ADR-134 §4), a `DomainKey`.
///
/// It authorizes no operation in v1 and only selects the per-Principal
/// Session `network` disclosure. It is granted only through explicit-grant
/// provisioning, as [`crate::GatewayOperationV1::NETWORK`].
pub const GATEWAY_NETWORK_CAPABILITY_V1: &str = "gateway.network.v1";

/// Digest domain of one canonical GMP1 record, distinct from EPF1's.
const GMP1_DIGEST_DOMAIN: &[u8] = b"PiglorOS.GatewayModeProfile.v1\0";
/// Ingress tag of a loopback TCP HTTP listener.
const INGRESS_LOOPBACK_HTTP: u8 = 1;
/// Ingress tag of a non-loopback, public read-only (spectator) listener.
const INGRESS_PUBLIC_READ_ONLY: u8 = 2;
/// Ingress tag of the Unix-domain Fork-admission socket.
const INGRESS_FORK_ADMISSION_SOCKET: u8 = 3;
/// Revocation freshness of a mode whose single bound store makes revocation
/// state current by construction (D10).
const REVOCATION_CURRENT_BY_CONSTRUCTION: u8 = 1;
/// The `epf1_field` value for a security revision with no installed EPF1.
const EPF1_EXPLICIT_ABSENT: u8 = 0x00;

/// Closed failures of composing, binding and migrating a Gateway execution
/// mode.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum GatewayModeErrorV1 {
    /// The `--profile` value names no compiled execution-mode profile.
    #[error("unknown gateway execution-mode profile")]
    UnknownProfile,
    /// The `--network-grant` value names no network grant.
    #[error("unknown network grant")]
    UnknownNetworkGrant,
    /// Execution-mode profiles and their store lock require Linux.
    #[error("gateway execution-mode profiles require Linux")]
    UnsupportedPlatform,
    /// The compiled profile bytes failed their own GMP1 rules.
    #[error("compiled gateway execution-mode profile is invalid")]
    InvalidProfileRecord,
    /// A composed listener is outside the profile's ingress.
    #[error("a composed listener is outside the execution mode's ingress")]
    ListenerOutsideIngress,
    /// A network-bearing feature lacks its `--network-grant`.
    #[error("a network-bearing feature requires its --network-grant")]
    NetworkGrantRequired,
    /// The execution mode accepts no network grant.
    #[error("the execution mode accepts no --network-grant")]
    NetworkGrantRefused,
    /// `OwnTracks` ingress needs a loopback bind.
    #[error("OwnTracks ingress requires a loopback bind")]
    OwnTracksRequiresLoopback,
    /// `LEDGER_SOURCE` names a network source.
    #[error("LEDGER_SOURCE must be a local filesystem path")]
    NetworkLedgerSource,
    /// Startup predicate 6, `air-gapped-no-route`, found a network path or a
    /// network capability (ADR-135 §4).
    #[error("air-gapped-no-route refused the Air-Gapped mode: {0}")]
    NetworkPathPresent(AirGappedNoRouteDenialV1),
    /// The execution mode declares `bundle-closure-verified` and `serve` named
    /// no `--bundle` folder.
    #[error("the Air-Gapped mode requires --bundle <folder>")]
    BundleRequired,
    /// `--bundle` was given to a mode that does not check a bundle.
    #[error("only the Air-Gapped mode accepts --bundle")]
    BundleRefused,
    /// Startup predicate 7, `bundle-closure-verified`, refused the folder.
    #[error(transparent)]
    BundleClosure(#[from] BundleClosureErrorV1),
    /// The store refused or failed the binding operation.
    #[error("store execution-mode binding failed: {0}")]
    Store(#[from] pos_core::GatewayModeBindingErrorV1),
    /// The store is bound to another execution mode.
    #[error(
        "store is bound to another execution mode; run migrate-mode, or migrate-mode --owner-store for a store served with --owner-store"
    )]
    ModeMismatch,
    /// The store's mode lock is held by another process or cannot be taken.
    #[error("store execution-mode lock is unavailable")]
    StoreLockUnavailable,
    /// The bound execution mode refuses this operation.
    #[error("the store's execution mode refuses this operation")]
    RefusedInMode,
    /// A write found this process's binding epoch stale (ADR-134 §8).
    #[error("gateway mode binding is stale")]
    Stale,
    /// The store's Local Principal holds the network capability, which the
    /// execution mode refuses (ADR-134 §4, D6).
    #[error(
        "the Local Principal holds the network capability gateway.network.v1, which this \
         execution mode refuses: keep the Local mode, or provision a new store whose Principal \
         omits it"
    )]
    PrincipalNetworkRefused,
    /// The database has another store version.
    #[error(transparent)]
    StoreVersion(#[from] pos_core::StoreVersionRefusalV1),
}

impl GatewayModeErrorV1 {
    /// A failed store open: a version refusal keeps its message.
    pub(crate) fn from_open(error: pos_core::CoreError) -> Self {
        error.into_store_version().map_or(
            Self::Store(pos_core::GatewayModeBindingErrorV1::Unavailable),
            Self::StoreVersion,
        )
    }
}

/// The closed set of compiled Gateway execution-mode profile identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayModeProfileIdV1 {
    /// `gateway-mode-local-v1`.
    Local,
    /// `gateway-mode-air-gapped-v1`.
    AirGapped,
}

impl GatewayModeProfileIdV1 {
    const ALL: [Self; 2] = [Self::Local, Self::AirGapped];

    /// The profile identifier text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => LOCAL_MODE_PROFILE_ID,
            Self::AirGapped => AIR_GAPPED_MODE_PROFILE_ID,
        }
    }

    /// The disclosed `mode` the profile pairs with (ADR-134 §2 field 4).
    #[must_use]
    pub const fn mode(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::AirGapped => "air-gapped",
        }
    }
}

impl FromStr for GatewayModeProfileIdV1 {
    type Err = GatewayModeErrorV1;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|id| id.as_str() == value)
            .ok_or(GatewayModeErrorV1::UnknownProfile)
    }
}

/// One explicit operator network grant (`--network-grant`, ADR-134 §4).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GatewayNetworkGrantV1 {
    /// `owntracks`: authenticated `OwnTracks` ingress on the loopback bind.
    OwnTracks,
    /// `public-read-only`: the non-loopback read-only spectator listener.
    PublicReadOnly,
}

impl GatewayNetworkGrantV1 {
    /// The `--network-grant` value, as Session discloses it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OwnTracks => "owntracks",
            Self::PublicReadOnly => "public-read-only",
        }
    }

    /// The one-byte security-revision tag (ADR-134 §6).
    const fn tag(self) -> u8 {
        match self {
            Self::OwnTracks => 0x01,
            Self::PublicReadOnly => 0x02,
        }
    }
}

impl FromStr for GatewayNetworkGrantV1 {
    type Err = GatewayModeErrorV1;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "owntracks" => Ok(Self::OwnTracks),
            "public-read-only" => Ok(Self::PublicReadOnly),
            _ => Err(GatewayModeErrorV1::UnknownNetworkGrant),
        }
    }
}

/// The host-owned facts of one `serve` composition that the startup
/// predicates check (ADR-134 §4).
#[derive(Clone, Debug)]
pub struct GatewayServeCompositionV1 {
    /// The TCP HTTP bind.
    pub tcp_addr: SocketAddr,
    /// The `--owntracks-owner-key` path, when `OwnTracks` ingress is composed.
    pub owntracks_owner_key: Option<PathBuf>,
    /// The Unix-domain Fork-admission socket, when it is composed.
    pub fork_admission_socket: Option<PathBuf>,
    /// The configured `LEDGER_SOURCE`, if any.
    pub ledger_source: Option<OsString>,
    /// The sorted, duplicate-free `--network-grant` set.
    pub network_grants: BTreeSet<GatewayNetworkGrantV1>,
    /// The `--allowed-host` names the loopback listener also answers to.
    pub listed_hosts: BTreeSet<ListedHostV1>,
    /// The `--bundle` folder of the Air-Gapped bundle closure.
    pub bundle: Option<PathBuf>,
}

/// A GMP1 digest. It has no conversion to `pos_core::Hash`, `[u8; 32]` or any
/// EPF1 type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct GatewayModeProfileDigestV1([u8; 32]);

impl GatewayModeProfileDigestV1 {
    fn of(bytes: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(GMP1_DIGEST_DOMAIN);
        hasher.update(bytes);
        Self(*hasher.finalize().as_bytes())
    }

    /// The 32 bytes the §6 security revision binds.
    const fn revision_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// The 32 bytes the store port records.
    const fn store_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// Lower-case hexadecimal for operator disclosure.
    fn to_hex(self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        self.0
            .iter()
            .flat_map(|byte| {
                [
                    DIGITS[usize::from(byte >> 4)],
                    DIGITS[usize::from(byte & 0x0f)],
                ]
            })
            .map(char::from)
            .collect()
    }
}

/// One compiled execution-mode profile.
#[derive(Clone, Debug)]
pub(crate) struct GatewayModeProfileV1 {
    id: GatewayModeProfileIdV1,
    record: Gmp1RecordV1,
    digest: GatewayModeProfileDigestV1,
}

impl GatewayModeProfileV1 {
    /// Decode compiled `bytes` as the profile of `id`.
    fn decode(id: GatewayModeProfileIdV1, bytes: &[u8]) -> Result<Self, GatewayModeErrorV1> {
        decode_gmp1(bytes)
            .filter(|record| record.mode_profile_id == id.as_str())
            .map(|record| Self {
                id,
                record,
                digest: GatewayModeProfileDigestV1::of(bytes),
            })
            .ok_or(GatewayModeErrorV1::InvalidProfileRecord)
    }

    /// The neutral store reference of this profile.
    fn reference(&self) -> Result<GatewayModeProfileRefV1, GatewayModeErrorV1> {
        GatewayModeProfileRefV1::try_new(self.id.as_str(), self.digest.store_bytes())
            .map_err(GatewayModeErrorV1::Store)
    }

    fn allows_ingress(&self, tag: u8) -> bool {
        self.record.ingress.contains(&tag)
    }
}

/// Decode one canonical GMP1 record; `None` for anything else, EPF1 bytes
/// included. The magic, version and platform fields are checked by the exact
/// re-encoding, which writes their only valid values; a GMP1 that fits its
/// rules is far below the 4 KiB bound.
fn decode_gmp1(bytes: &[u8]) -> Option<Gmp1RecordV1> {
    let items = ciborium::de::from_reader::<Value, _>(bytes)
        .ok()?
        .into_array()
        .ok()?;
    let [_magic, _version, id, semantic_version, mode, network_allowed, ingress, predicates, freshness, registration, _platform, previous] =
        <[Value; 12]>::try_from(items).ok()?;
    let record = Gmp1RecordV1 {
        mode_profile_id: text(id)?,
        semantic_version: text(semantic_version)?,
        mode: small(&mode)?,
        network_allowed: network_allowed.as_bool()?,
        ingress: small_list(ingress)?,
        startup_predicates: small_list(predicates)?,
        revocation_freshness: small(&freshness)?,
        registration_profile_id: text(registration)?,
        previous_mode_profile_digest: optional_digest(previous).ok()?,
    };
    (record.validate().is_ok() && record.encode() == bytes).then_some(record)
}

fn text(value: Value) -> Option<String> {
    value.into_text().ok()
}

fn small(value: &Value) -> Option<u8> {
    value
        .as_integer()
        .and_then(|integer| u8::try_from(integer).ok())
}

fn small_list(value: Value) -> Option<Vec<u8>> {
    value
        .into_array()
        .ok()
        .and_then(|items| items.iter().map(small).collect())
}

/// A 32-byte string or `null` field; `Err` for any other value.
fn optional_digest(value: Value) -> Result<Option<[u8; 32]>, ()> {
    if value.is_null() {
        Ok(None)
    } else {
        value
            .into_bytes()
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(Some)
            .ok_or(())
    }
}

/// The compiled profile of `id`. Execution-mode profiles serve Linux only;
/// every other platform fails closed.
pub(crate) fn installed_gateway_mode_profile_v1(
    id: GatewayModeProfileIdV1,
) -> Result<GatewayModeProfileV1, GatewayModeErrorV1> {
    let bytes = match id {
        GatewayModeProfileIdV1::Local => compiled::GATEWAY_MODE_LOCAL_V1,
        GatewayModeProfileIdV1::AirGapped => compiled::GATEWAY_MODE_AIR_GAPPED_V1,
    };
    refuse(
        !cfg!(target_os = "linux"),
        GatewayModeErrorV1::UnsupportedPlatform,
    )
    .and_then(|()| GatewayModeProfileV1::decode(id, bytes))
}

/// Run the step-2 startup predicates of `id` before any lock or store.
///
/// These are predicates 1 to 4, the pure configuration checks, and, for a
/// profile that declares them, predicate 6 `air-gapped-no-route` over this
/// process's `/proc/self` facts and predicate 7 `bundle-closure-verified` over
/// the `--bundle` folder; they run before any lock, store, ledger or listener.
///
/// # Errors
/// Returns the first refused predicate.
pub fn verify_gateway_serve_composition_v1(
    id: GatewayModeProfileIdV1,
    composition: &GatewayServeCompositionV1,
) -> Result<(), GatewayModeErrorV1> {
    installed_gateway_mode_profile_v1(id)
        .and_then(|profile| verify_predicates(&profile, composition))
        .map(drop)
}

fn verify_predicates(
    profile: &GatewayModeProfileV1,
    composition: &GatewayServeCompositionV1,
) -> Result<Option<VerifiedBundleClosureV1>, GatewayModeErrorV1> {
    listeners_within_ingress(profile, composition)
        .and_then(|()| network_features_granted(profile, composition))
        .and_then(|()| no_network_ledger_source(composition))
        .and_then(|()| air_gapped_no_route(profile))
        .and_then(|()| bundle_closure_verified(profile, composition.bundle.as_deref()))
}

/// Predicate 7: a profile that declares `bundle-closure-verified` runs only
/// with a `bundle` folder that matches its manifest, and every other profile
/// accepts none.
fn bundle_closure_verified(
    profile: &GatewayModeProfileV1,
    bundle: Option<&Path>,
) -> Result<Option<VerifiedBundleClosureV1>, GatewayModeErrorV1> {
    let declared = profile
        .record
        .startup_predicates
        .contains(&BUNDLE_CLOSURE_VERIFIED);
    match (declared, bundle) {
        (true, Some(folder)) => verify_bundle_closure(folder)
            .map(Some)
            .map_err(GatewayModeErrorV1::BundleClosure),
        (true, None) => Err(GatewayModeErrorV1::BundleRequired),
        (false, Some(_)) => Err(GatewayModeErrorV1::BundleRefused),
        (false, None) => Ok(None),
    }
}

/// Predicate 6: a profile that declares `air-gapped-no-route` runs only in a
/// loopback-only namespace without network capabilities, read from this
/// process's own `/proc/self` facts and never from caller input.
fn air_gapped_no_route(profile: &GatewayModeProfileV1) -> Result<(), GatewayModeErrorV1> {
    if profile
        .record
        .startup_predicates
        .contains(&AIR_GAPPED_NO_ROUTE)
    {
        check_air_gapped_no_route_v1(&AirGappedHostFactsV1::read())
            .map_err(GatewayModeErrorV1::NetworkPathPresent)
    } else {
        Ok(())
    }
}

fn refuse(refused: bool, error: GatewayModeErrorV1) -> Result<(), GatewayModeErrorV1> {
    if refused {
        Err(error)
    } else {
        Ok(())
    }
}

/// Predicate 2: every composed listener is in the profile's ingress, and the
/// spectator listener has its operator grant.
fn listeners_within_ingress(
    profile: &GatewayModeProfileV1,
    composition: &GatewayServeCompositionV1,
) -> Result<(), GatewayModeErrorV1> {
    let loopback = composition.tcp_addr.ip().is_loopback();
    let tcp = if loopback {
        INGRESS_LOOPBACK_HTTP
    } else {
        INGRESS_PUBLIC_READ_ONLY
    };
    let outside = !profile.allows_ingress(tcp)
        || (composition.fork_admission_socket.is_some()
            && !profile.allows_ingress(INGRESS_FORK_ADMISSION_SOCKET));
    let ungranted = !loopback
        && !composition
            .network_grants
            .contains(&GatewayNetworkGrantV1::PublicReadOnly);
    refuse(outside, GatewayModeErrorV1::ListenerOutsideIngress)
        .and_then(|()| refuse(ungranted, GatewayModeErrorV1::NetworkGrantRequired))
}

/// Predicate 3: a mode without network accepts no grant, and `OwnTracks`
/// needs its grant and a loopback bind; it is never silently dropped.
fn network_features_granted(
    profile: &GatewayModeProfileV1,
    composition: &GatewayServeCompositionV1,
) -> Result<(), GatewayModeErrorV1> {
    let owntracks = composition.owntracks_owner_key.is_some();
    refuse(
        !profile.record.network_allowed && !composition.network_grants.is_empty(),
        GatewayModeErrorV1::NetworkGrantRefused,
    )
    .and_then(|()| {
        refuse(
            owntracks
                && !composition
                    .network_grants
                    .contains(&GatewayNetworkGrantV1::OwnTracks),
            GatewayModeErrorV1::NetworkGrantRequired,
        )
    })
    .and_then(|()| {
        refuse(
            owntracks && !composition.tcp_addr.ip().is_loopback(),
            GatewayModeErrorV1::OwnTracksRequiresLoopback,
        )
    })
}

/// Predicate 4: the ledger source is absent or a local filesystem path.
fn no_network_ledger_source(
    composition: &GatewayServeCompositionV1,
) -> Result<(), GatewayModeErrorV1> {
    refuse(
        composition
            .ledger_source
            .as_ref()
            .is_some_and(|source| source.to_string_lossy().contains("://")),
        GatewayModeErrorV1::NetworkLedgerSource,
    )
}

/// The process-wide signal that a write found this binding stale.
#[derive(Debug, Default)]
pub(crate) struct GatewayModeStaleSignalV1 {
    fired: AtomicBool,
    notify: tokio::sync::Notify,
}

impl GatewayModeStaleSignalV1 {
    /// Record a stale write and wake the serve loop.
    pub(crate) fn fire(&self) {
        self.fired.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    /// Whether a write found the binding stale.
    pub(crate) fn fired(&self) -> bool {
        self.fired.load(Ordering::Acquire)
    }

    /// Resolve once a write found the binding stale.
    pub(crate) async fn wait(&self) {
        self.notify.notified().await;
    }
}

/// Response extension of a write that this process's stale binding refused
/// (ADR-134 §8). The serve loop stops on it after the `503`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ModeBindingStaleResponseV1;

/// The §6 security-revision inputs of one bound execution mode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GatewayExecutionModeRevisionV1 {
    mode_profile: [u8; 32],
    grants: Vec<u8>,
    revocation_current_by_construction: bool,
}

impl GatewayExecutionModeRevisionV1 {
    /// The ordered §6 fields that precede the registry digest and the
    /// revocation byte: GMP1 digest, `epf1_field`, sorted grant tags.
    pub(crate) fn fields(&self) -> [&[u8]; 3] {
        [
            &self.mode_profile,
            std::slice::from_ref(&EPF1_EXPLICIT_ABSENT),
            &self.grants,
        ]
    }

    /// Whether revocation state is current by construction (Air-Gapped, D10).
    pub(crate) const fn revocation_current_by_construction(&self) -> bool {
        self.revocation_current_by_construction
    }
}

/// The current execution mode of one binding as `Session` alone discloses
/// it (ADR-134 §5): the profile, its digest, the store binding epoch, the
/// operator's network grants and whether the profile allows network.
#[derive(Clone, Debug)]
pub(crate) struct GatewaySessionModeV1 {
    id: GatewayModeProfileIdV1,
    digest_hex: String,
    binding_epoch: NonZeroU64,
    network_allowed: bool,
    network_grants: Vec<&'static str>,
}

fn mode_profile_fields(
    id: GatewayModeProfileIdV1,
    digest_hex: &str,
    binding_epoch: NonZeroU64,
    capacity: usize,
) -> serde_json::Map<String, serde_json::Value> {
    let mut fields = serde_json::Map::with_capacity(capacity);
    fields.insert(
        "profile_kind".to_owned(),
        serde_json::Value::String("gateway-mode-v1".to_owned()),
    );
    fields.insert(
        "mode_profile_id".to_owned(),
        serde_json::Value::String(id.as_str().to_owned()),
    );
    fields.insert(
        "mode".to_owned(),
        serde_json::Value::String(id.mode().to_owned()),
    );
    fields.insert(
        "mode_profile_digest".to_owned(),
        serde_json::Value::String(digest_hex.to_owned()),
    );
    fields.insert(
        "binding_epoch".to_owned(),
        serde_json::Value::from(binding_epoch.get()),
    );
    fields
}

impl GatewaySessionModeV1 {
    /// The `SessionModeProfile` of a Principal that does or does not hold
    /// [`GATEWAY_NETWORK_CAPABILITY_V1`].
    pub(crate) fn disclosure(&self, network_capability: bool) -> serde_json::Value {
        let mut fields = mode_profile_fields(self.id, &self.digest_hex, self.binding_epoch, 7);
        fields.insert(
            "network_grants".to_owned(),
            serde_json::json!(self.network_grants),
        );
        fields.insert(
            "network".to_owned(),
            serde_json::Value::String(
                network_posture(self.network_allowed, network_capability).to_owned(),
            ),
        );
        serde_json::Value::Object(fields)
    }

    /// The `ModeProfile` disclosure of this binding without Session-only
    /// network fields.
    pub(crate) fn mode_profile_disclosure(&self) -> serde_json::Value {
        serde_json::Value::Object(mode_profile_fields(
            self.id,
            &self.digest_hex,
            self.binding_epoch,
            5,
        ))
    }

    /// Whether the bound profile allows network (ADR-134 §2 field 5).
    pub(crate) const fn network_allowed(&self) -> bool {
        self.network_allowed
    }

    /// The disclosed digest and binding epoch a host provenance digest binds.
    pub(crate) const fn provenance_fields(&self) -> (&str, u64) {
        (self.digest_hex.as_str(), self.binding_epoch.get())
    }
}

/// The GMP1 binding one commit was produced under (ADR-134 §5): the
/// profile and binding epoch its commit evidence records.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GatewayProducedUnderV1 {
    id: GatewayModeProfileIdV1,
    digest_hex: String,
    binding_epoch: NonZeroU64,
}

impl GatewayProducedUnderV1 {
    /// The `ModeProfile` disclosure of the binding.
    pub(crate) fn disclosure(&self) -> serde_json::Value {
        serde_json::Value::Object(mode_profile_fields(
            self.id,
            &self.digest_hex,
            self.binding_epoch,
            5,
        ))
    }

    /// The `ProducedUnderModeProfile` entry of the binding.
    pub(crate) fn produced_under_entry(&self) -> serde_json::Value {
        serde_json::json!({
            "mode_profile_id": self.id.as_str(),
            "mode_profile_digest": self.digest_hex,
            "binding_epoch": self.binding_epoch.get(),
        })
    }

    /// The disclosed digest and binding epoch a provenance digest binds.
    pub(crate) const fn provenance_fields(&self) -> (&str, u64) {
        (self.digest_hex.as_str(), self.binding_epoch.get())
    }
}

/// The store's current binding as the 32 bytes of its compiled GMP1 digest
/// and its epoch, the binding an erasure submission records in its ELADM1;
/// `None` for an unbound store
/// or a profile this binary does not compile.
pub(crate) fn current_binding_v1(
    port: &dyn pos_core::GatewayModeBindingPortV1,
) -> Option<([u8; 32], NonZeroU64)> {
    port.load_mode_binding().ok().flatten().and_then(|record| {
        compiled_profile_of(record.profile())
            .ok()
            .map(|(_, profile)| (profile.profile_digest(), record.binding_epoch()))
    })
}

/// The binding an ELADM1 records, from its GMP1 digest and binding epoch;
/// `None` for an epoch of zero or a digest of no compiled profile.
pub(crate) fn produced_under_digest_v1(
    digest: [u8; 32],
    binding_epoch: u64,
) -> Option<GatewayProducedUnderV1> {
    NonZeroU64::new(binding_epoch).and_then(|binding_epoch| {
        GatewayModeProfileIdV1::ALL.into_iter().find_map(|id| {
            installed_gateway_mode_profile_v1(id)
                .ok()
                .filter(|profile| profile.digest.store_bytes() == digest)
                .map(|profile| GatewayProducedUnderV1 {
                    id: profile.id,
                    digest_hex: profile.digest.to_hex(),
                    binding_epoch,
                })
        })
    })
}

/// The binding the commit of segment-local sequence `seq` of `timeline` was
/// produced under, or with no commit the binding the next commit would be
/// produced under: the epoch its commit evidence records (the store's
/// current epoch) and that epoch's history entry, or `None` when the store
/// records no such epoch or the epoch names no compiled profile.
pub(crate) fn produced_under_v1(
    port: &dyn pos_core::GatewayModeBindingPortV1,
    commit: Option<(pos_core::TimelineId, pos_core::Seq)>,
) -> Option<GatewayProducedUnderV1> {
    let epoch = match commit {
        Some((timeline, seq)) => port.load_commit_epoch(timeline, seq).ok().flatten(),
        None => port
            .load_mode_binding()
            .ok()
            .flatten()
            .map(|record| record.binding_epoch()),
    };
    epoch.and_then(|epoch| {
        port.load_mode_binding_history()
            .ok()
            .and_then(|history| {
                history
                    .into_iter()
                    .find(|entry| entry.record().binding_epoch() == epoch)
            })
            .and_then(|entry| compiled_profile_of(entry.record().profile()).ok())
            .and_then(|(id, _)| installed_gateway_mode_profile_v1(id).ok())
            .map(|profile| GatewayProducedUnderV1 {
                id: profile.id,
                digest_hex: profile.digest.to_hex(),
                binding_epoch: epoch,
            })
    })
}

/// The per-Principal `network` posture: `absent` in a mode without network,
/// else `capability-granted` only for a holder of the network capability.
const fn network_posture(network_allowed: bool, network_capability: bool) -> &'static str {
    match (network_allowed, network_capability) {
        (false, _) => "absent",
        (true, false) => "denied",
        (true, true) => "capability-granted",
    }
}

/// Opaque handle of one composition-verified, store-bound execution mode.
///
/// Only [`bind_gateway_mode_v1`] returns one. It has no public constructor,
/// field, or byte or digest accessor; its `Debug` output is redacted.
#[derive(Clone)]
pub struct GatewayModeBindingV1 {
    profile: GatewayModeProfileV1,
    composition: GatewayServeCompositionV1,
    binding_epoch: NonZeroU64,
    stale: Arc<GatewayModeStaleSignalV1>,
    closure: Option<Arc<VerifiedBundleClosureV1>>,
}

impl fmt::Debug for GatewayModeBindingV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("GatewayModeBindingV1 { .. }")
    }
}

impl GatewayModeBindingV1 {
    /// The handle of `profile` over `composition`, bound at the store's
    /// `binding_epoch`. The epoch is fixed for the process: a migration needs
    /// the exclusive store lock, and a stale write stops the process.
    fn new(
        profile: GatewayModeProfileV1,
        composition: GatewayServeCompositionV1,
        binding_epoch: NonZeroU64,
    ) -> Self {
        Self {
            profile,
            composition,
            binding_epoch,
            stale: Arc::default(),
            closure: None,
        }
    }

    /// This binding with the bundle closure that predicate 7 verified.
    fn holding(mut self, closure: Option<VerifiedBundleClosureV1>) -> Self {
        self.closure = closure.map(Arc::new);
        self
    }

    /// The digests of the verified bundle closure and of each of its files.
    #[cfg(target_os = "linux")]
    pub(crate) fn verified_closure(&self) -> Option<([u8; 32], &[[u8; 32]])> {
        self.closure
            .as_deref()
            .map(|closure| (closure.manifest_digest, closure.member_digests.as_slice()))
    }

    /// The TCP bind the startup predicates verified; the listener binds it.
    #[must_use]
    pub const fn tcp_addr(&self) -> SocketAddr {
        self.composition.tcp_addr
    }

    /// The names the operator listed for the loopback listener.
    #[must_use]
    pub const fn listed_hosts(&self) -> &BTreeSet<ListedHostV1> {
        &self.composition.listed_hosts
    }

    /// The verified `OwnTracks` owner-key path, when ingress is composed.
    #[must_use]
    pub fn owntracks_owner_key(&self) -> Option<&Path> {
        self.composition.owntracks_owner_key.as_deref()
    }

    /// The verified Fork-admission socket, when it is composed.
    #[must_use]
    pub fn fork_admission_socket(&self) -> Option<&Path> {
        self.composition.fork_admission_socket.as_deref()
    }

    /// Check that `host`'s store holds exactly this binding, so a handle
    /// never composes over a host it was not bound on.
    ///
    /// # Errors
    /// Returns the store's read error, [`pos_core::GatewayModeBindingErrorV1::Unbound`]
    /// for an unbound store, or [`GatewayModeErrorV1::ModeMismatch`].
    pub(crate) fn verify_host(
        &self,
        host: &mut ErasureExecutionHostV1,
    ) -> Result<(), GatewayModeErrorV1> {
        let stored = host
            .gateway_mode_binding()
            .load_mode_binding()
            .map_err(GatewayModeErrorV1::Store)
            .and_then(|stored| {
                stored.ok_or(GatewayModeErrorV1::Store(
                    pos_core::GatewayModeBindingErrorV1::Unbound,
                ))
            });
        stored.and_then(|record| {
            self.profile.reference().and_then(|expected| {
                refuse(
                    record.profile() != &expected,
                    GatewayModeErrorV1::ModeMismatch,
                )
            })
        })
    }

    /// `authorization` bound to this mode over `host`, whose store must
    /// record this binding.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn bind_host_authorization(
        &self,
        host: &mut ErasureExecutionHostV1,
        authorization: crate::GatewayAuthorization,
    ) -> Result<crate::GatewayAuthorization, crate::GatewayError> {
        self.verify_host(host)
            .map_err(|error| binding_check_error(&error))
            .and_then(|()| {
                authorization
                    .with_mode_binding(self)
                    .map_err(|_| crate::GatewayError::AuthorizationUnavailable)
            })
    }

    /// The §6 revision inputs of this binding.
    pub(crate) fn revision_input(&self) -> GatewayExecutionModeRevisionV1 {
        GatewayExecutionModeRevisionV1 {
            mode_profile: self.profile.digest.revision_bytes(),
            grants: self
                .composition
                .network_grants
                .iter()
                .map(|grant| grant.tag())
                .collect(),
            revocation_current_by_construction: self.profile.record.revocation_freshness
                == REVOCATION_CURRENT_BY_CONSTRUCTION,
        }
    }

    /// The bound execution mode.
    #[cfg(target_os = "linux")]
    pub(crate) const fn mode_id(&self) -> GatewayModeProfileIdV1 {
        self.profile.id
    }

    /// The ADR-058 profile this mode's own Plugin registration selects
    /// (field 9); it never authorizes.
    pub(crate) fn registration_profile_id(&self) -> &str {
        &self.profile.record.registration_profile_id
    }

    /// The signal a stale write fires.
    pub(crate) fn stale_signal(&self) -> Arc<GatewayModeStaleSignalV1> {
        Arc::clone(&self.stale)
    }

    /// The `ModeProfile` of a commit produced under this binding.
    #[cfg(test)]
    pub(crate) fn produced_under(&self) -> GatewayProducedUnderV1 {
        GatewayProducedUnderV1 {
            id: self.profile.id,
            digest_hex: self.profile.digest.to_hex(),
            binding_epoch: self.binding_epoch,
        }
    }

    /// The current execution mode `Session` discloses.
    pub(crate) fn session_mode(&self) -> GatewaySessionModeV1 {
        GatewaySessionModeV1 {
            id: self.profile.id,
            digest_hex: self.profile.digest.to_hex(),
            binding_epoch: self.binding_epoch,
            network_allowed: self.profile.record.network_allowed,
            network_grants: self
                .composition
                .network_grants
                .iter()
                .map(|grant| grant.as_str())
                .collect(),
        }
    }
}

/// Bind the opened store of `host` to the compiled profile `id`.
///
/// This runs ADR-134 §4 predicates 1 to 5 and §8 and attaches the binding's
/// epoch to the host's one adapter instance before its first write. It is
/// the only way to obtain a [`GatewayModeBindingV1`].
///
/// An empty store is bound at epoch 1; a store bound to the same profile is
/// attached; a store bound to the revision this profile names as its previous
/// digest rotates one hop. A populated unbound store and any other binding
/// are refused: only `migrate-mode` changes the mode.
///
/// # Errors
/// Returns the first refused predicate or store binding failure.
pub fn bind_gateway_mode_v1(
    id: GatewayModeProfileIdV1,
    composition: GatewayServeCompositionV1,
    host: &mut ErasureExecutionHostV1,
) -> Result<GatewayModeBindingV1, GatewayModeErrorV1> {
    installed_gateway_mode_profile_v1(id)
        .and_then(|profile| {
            verify_predicates(&profile, &composition).map(|closure| (profile, closure))
        })
        .and_then(|(profile, closure)| {
            bind_verified(profile, composition, host).map(|binding| binding.holding(closure))
        })
}

/// Bind, attach or rotate `host`'s store to `profile`, whose predicates over
/// `composition` hold, and return the handle at the store's binding epoch.
fn bind_verified(
    profile: GatewayModeProfileV1,
    composition: GatewayServeCompositionV1,
    host: &mut ErasureExecutionHostV1,
) -> Result<GatewayModeBindingV1, GatewayModeErrorV1> {
    bind_store(host.gateway_mode_binding(), &profile)
        .map(|record| GatewayModeBindingV1::new(profile, composition, record.binding_epoch()))
}

/// The Gateway error of a failed host binding check: a store bound to
/// another mode, or unbound, makes this handle stale (the process stops); a
/// binding that cannot be read is an unavailable store, not a stale one.
#[cfg(any(test, feature = "test-support"))]
fn binding_check_error(error: &GatewayModeErrorV1) -> crate::GatewayError {
    match error {
        GatewayModeErrorV1::ModeMismatch
        | GatewayModeErrorV1::Store(pos_core::GatewayModeBindingErrorV1::Unbound) => {
            crate::GatewayError::Store(pos_core::CoreError::ModeBindingStale)
        }
        _ => crate::GatewayError::Store(pos_core::CoreError::Storage(
            "gateway execution-mode binding is unavailable".to_owned(),
        )),
    }
}

/// What predicate 5 does with the store's current binding.
#[derive(Debug, Eq, PartialEq)]
enum BindingDecisionV1 {
    Bind,
    Attach,
    Rotate(GatewayModeProfileRefV1),
}

fn decide(
    stored: Option<GatewayModeBindingRecordV1>,
    current: &GatewayModeProfileRefV1,
    previous: Option<[u8; 32]>,
) -> Result<BindingDecisionV1, GatewayModeErrorV1> {
    match stored {
        None => Ok(BindingDecisionV1::Bind),
        Some(record) if record.profile() == current => Ok(BindingDecisionV1::Attach),
        Some(record)
            if record.profile().profile_id() == current.profile_id()
                && previous == Some(record.profile().profile_digest()) =>
        {
            Ok(BindingDecisionV1::Rotate(record.profile().clone()))
        }
        Some(_) => Err(GatewayModeErrorV1::ModeMismatch),
    }
}

fn bind_store(
    port: &mut dyn GatewayModeBindingPortV1,
    profile: &GatewayModeProfileV1,
) -> Result<GatewayModeBindingRecordV1, GatewayModeErrorV1> {
    profile.reference().and_then(|current| {
        port.load_mode_binding()
            .map_err(GatewayModeErrorV1::Store)
            .and_then(|stored| {
                decide(
                    stored,
                    &current,
                    profile.record.previous_mode_profile_digest,
                )
            })
            .and_then(|decision| apply_decision(port, current, decision))
    })
}

fn apply_decision(
    port: &mut dyn GatewayModeBindingPortV1,
    current: GatewayModeProfileRefV1,
    decision: BindingDecisionV1,
) -> Result<GatewayModeBindingRecordV1, GatewayModeErrorV1> {
    let host = GatewayModeBindingHostV1::new();
    match decision {
        BindingDecisionV1::Bind => port.bind_empty_store_mode(host.authorize_bind(current)),
        BindingDecisionV1::Attach => port.attach_mode_binding(&current),
        BindingDecisionV1::Rotate(from) => host
            .authorize_rotation(from, current)
            .and_then(|permit| port.rotate_mode(permit)),
    }
    .map_err(binding_change_error)
}

/// A binding that changed after predicate 5 read it is another mode.
const fn binding_change_error(error: pos_core::GatewayModeBindingErrorV1) -> GatewayModeErrorV1 {
    if matches!(error, pos_core::GatewayModeBindingErrorV1::Mismatch) {
        GatewayModeErrorV1::ModeMismatch
    } else {
        GatewayModeErrorV1::Store(error)
    }
}

/// Attach an offline writer to its store's binding and return the bound mode.
///
/// Offline writers never bind: an unbound, populated-unbound or unreadable
/// store is refused, and so is a binding no compiled profile matches.
///
/// # Errors
/// Returns the store's refusal or [`GatewayModeErrorV1::ModeMismatch`].
pub fn attach_offline_writer_v1(
    store: &mut dyn GatewayModeBindingPortV1,
) -> Result<GatewayModeProfileIdV1, GatewayModeErrorV1> {
    store
        .load_mode_binding()
        .map_err(GatewayModeErrorV1::Store)
        .and_then(|stored| {
            stored.ok_or(GatewayModeErrorV1::Store(
                pos_core::GatewayModeBindingErrorV1::Unbound,
            ))
        })
        .and_then(|record| compiled_profile_of(record.profile()))
        .and_then(|(id, reference)| {
            store
                .attach_mode_binding(&reference)
                .map(|_| id)
                .map_err(binding_change_error)
        })
}

fn compiled_profile_of(
    profile: &GatewayModeProfileRefV1,
) -> Result<(GatewayModeProfileIdV1, GatewayModeProfileRefV1), GatewayModeErrorV1> {
    GatewayModeProfileIdV1::ALL
        .into_iter()
        .find_map(|id| {
            installed_gateway_mode_profile_v1(id)
                .and_then(|installed| installed.reference())
                .ok()
                .filter(|installed| installed == profile)
                .map(|installed| (id, installed))
        })
        .ok_or(GatewayModeErrorV1::ModeMismatch)
}

/// ADR-134 §4 and D6: a profile without network refuses a Local Principal
/// whose grant `names_network`.
fn refuse_principal_network(
    profile: &GatewayModeProfileV1,
    names_network: bool,
) -> Result<(), GatewayModeErrorV1> {
    refuse(
        names_network && !profile.record.network_allowed,
        GatewayModeErrorV1::PrincipalNetworkRefused,
    )
}

/// The refusal of [`refuse_principal_network`] for the compiled profile
/// `id`, for an offline writer that provisions a Principal.
#[cfg(target_os = "linux")]
pub(crate) fn refuse_principal_network_v1(
    id: GatewayModeProfileIdV1,
    names_network: bool,
) -> Result<(), GatewayModeErrorV1> {
    installed_gateway_mode_profile_v1(id)
        .and_then(|profile| refuse_principal_network(&profile, names_network))
}

/// Refuse an operation the Air-Gapped mode never composes.
pub(crate) fn refuse_air_gapped(mode: GatewayModeProfileIdV1) -> Result<(), GatewayModeErrorV1> {
    refuse(
        matches!(mode, GatewayModeProfileIdV1::AirGapped),
        GatewayModeErrorV1::RefusedInMode,
    )
}

/// The non-blocking advisory lock on `<sqlite-path>.gateway-mode.lock`
/// (ADR-134 §8): `serve` and every offline writer hold it shared for their
/// lifetime; `migrate-mode` holds it exclusive. Neither waits.
///
/// Taking it refuses a database of another store version, and one whose version cannot be read.
#[derive(Debug)]
pub struct GatewayModeStoreLockV1 {
    _file: std::fs::File,
}

impl GatewayModeStoreLockV1 {
    /// Take the shared lock of the store at `sqlite_path`.
    ///
    /// # Errors
    /// Returns [`GatewayModeErrorV1::StoreLockUnavailable`] while
    /// `migrate-mode` holds it or when the lock file cannot be opened,
    /// [`GatewayModeErrorV1::UnsupportedPlatform`] off Linux,
    /// [`GatewayModeErrorV1::StoreVersion`] for a database of another store
    /// version, and [`GatewayModeErrorV1::Store`] when the version cannot be
    /// read.
    pub fn shared(sqlite_path: &str) -> Result<Self, GatewayModeErrorV1> {
        Self::acquire(sqlite_path, false)
    }

    /// Take the exclusive lock of the store at `sqlite_path`.
    ///
    /// # Errors
    /// Returns [`GatewayModeErrorV1::StoreLockUnavailable`] while any
    /// other holder exists or when the lock file cannot be opened, else the
    /// other [`Self::shared`] refusals.
    pub fn exclusive(sqlite_path: &str) -> Result<Self, GatewayModeErrorV1> {
        Self::acquire(sqlite_path, true)
    }

    /// Open the lock file and take a non-blocking `flock` on it (the
    /// standard library's file lock is `flock(2)` on Linux). Other platforms
    /// fail closed.
    fn acquire(sqlite_path: &str, exclusive: bool) -> Result<Self, GatewayModeErrorV1> {
        refuse(
            !cfg!(target_os = "linux"),
            GatewayModeErrorV1::UnsupportedPlatform,
        )
        .and_then(|()| {
            lock_path(sqlite_path)
                .and_then(|lock| {
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .open(lock)
                        .ok()
                })
                .and_then(|file| {
                    let locked = if exclusive {
                        file.try_lock()
                    } else {
                        file.try_lock_shared()
                    };
                    locked.ok().map(|()| Self { _file: file })
                })
                .ok_or(GatewayModeErrorV1::StoreLockUnavailable)
        })
        .and_then(|lock| {
            // Commands take this lock before the store, so they report the refusal.
            pos_store::sqlite::SqliteStore::refuse_other_store_version(sqlite_path)
                .map(|()| lock)
                .map_err(GatewayModeErrorV1::from_open)
        })
    }
}

/// The lock file of the store at `sqlite_path`:
/// `<canonical store path>.gateway-mode.lock`. The store path is resolved
/// through every symlink (its parent directory when the file does not exist
/// yet), so every alias of one store names the same lock. A directory and a
/// dangling symlink are no store and have no lock.
fn lock_path(sqlite_path: &str) -> Option<PathBuf> {
    let path = Path::new(".").join(sqlite_path);
    path.canonicalize()
        .ok()
        .or_else(|| {
            // Only an absent store resolves through its parent: a dangling
            // symlink names no store and has no lock.
            path.symlink_metadata().err().and_then(|_| {
                path.parent()
                    .and_then(|parent| parent.canonicalize().ok())
                    .zip(path.file_name())
                    .map(|(directory, name)| directory.join(name))
            })
        })
        .filter(|store| !store.is_dir())
        .and_then(|store| {
            store.file_name().map(|name| {
                let mut lock = name.to_os_string();
                lock.push(".gateway-mode.lock");
                store.with_file_name(lock)
            })
        })
}

/// One authorized mode change between two compiled profiles.
pub(crate) struct GatewayModeMigrationV1 {
    from: GatewayModeProfileV1,
    to: GatewayModeProfileV1,
    permit: GatewayModeMigrationPermitV1,
}

impl GatewayModeMigrationV1 {
    /// The permit to migrate from `from` to `to`.
    ///
    /// # Errors
    /// Returns a profile or store permit refusal.
    pub(crate) fn authorize(
        from: GatewayModeProfileIdV1,
        to: GatewayModeProfileIdV1,
    ) -> Result<Self, GatewayModeErrorV1> {
        installed_gateway_mode_profile_v1(from)
            .and_then(|from| installed_gateway_mode_profile_v1(to).map(|to| (from, to)))
            .and_then(|(from, to)| {
                from.reference()
                    .and_then(|from_ref| to.reference().map(|to_ref| (from_ref, to_ref)))
                    .and_then(|(from_ref, to_ref)| {
                        GatewayModeBindingHostV1::new()
                            .authorize_migration(from_ref, to_ref)
                            .map_err(GatewayModeErrorV1::Store)
                    })
                    .map(|permit| Self { from, to, permit })
            })
    }

    /// Advance the binding of `store`, whose exclusive mode lock the caller
    /// holds, and return the operator audit line. A target mode without
    /// network refuses a store whose Local Principal holds the network
    /// capability, so the next `serve` never fails on it; a
    /// store whose authority records cannot be read is refused as
    /// unavailable, and nothing is written.
    ///
    /// # Errors
    /// Returns the refusal; nothing changes on failure.
    pub(crate) fn apply<S>(self, store: &mut S) -> Result<String, GatewayModeErrorV1>
    where
        S: AuthorityPersistencePortV1 + GatewayModeBindingPortV1,
    {
        let Self { from, to, permit } = self;
        crate::local_principal::names_network_capability(store)
            .and_then(|names| refuse_principal_network(&to, names))
            .and_then(|()| {
                store
                    .migrate_mode(permit)
                    .map_err(GatewayModeErrorV1::Store)
            })
            .map(|record| {
                format!(
                    "migrated gateway execution mode from {} ({}) to {} ({}) at binding epoch {}",
                    from.id.as_str(),
                    from.digest.to_hex(),
                    to.id.as_str(),
                    to.digest.to_hex(),
                    record.binding_epoch()
                )
            })
    }
}

/// Run `migrate-mode <sqlite-path> --from <id> --to <id>`.
///
/// Under the exclusive lock, advance the store's binding from `from` to `to`
/// (epoch + 1 and a history entry of kind migrate). Returns the operator
/// audit line. A target mode without network refuses a store whose Local
/// Principal holds the network capability.
///
/// # Errors
/// Returns a lock, profile or store refusal; nothing changes on failure.
pub fn migrate_gateway_mode_v1(
    sqlite_path: &str,
    from: GatewayModeProfileIdV1,
    to: GatewayModeProfileIdV1,
) -> Result<String, GatewayModeErrorV1> {
    let lock = GatewayModeStoreLockV1::exclusive(sqlite_path)?;
    let audit = refuse(
        !Path::new(sqlite_path).is_file(),
        GatewayModeErrorV1::Store(pos_core::GatewayModeBindingErrorV1::Unbound),
    )
    .and_then(|()| GatewayModeMigrationV1::authorize(from, to))
    .and_then(|migration| {
        pos_store::sqlite::SqliteStore::open(sqlite_path)
            .map_err(GatewayModeErrorV1::from_open)
            .and_then(|mut store| migration.apply(&mut store))
    });
    drop(lock);
    audit
}

/// A unit-test binding of the compiled `id` at epoch 1 with `grants`, for
/// in-crate fixtures that never open a bound store.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn test_binding(
    id: GatewayModeProfileIdV1,
    grants: impl IntoIterator<Item = GatewayNetworkGrantV1>,
) -> GatewayModeBindingV1 {
    test_binding_of(
        id,
        GatewayServeCompositionV1 {
            tcp_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            owntracks_owner_key: None,
            fork_admission_socket: None,
            ledger_source: None,
            network_grants: grants.into_iter().collect(),
            listed_hosts: BTreeSet::new(),
            bundle: None,
        },
    )
}

/// A unit-test binding of the compiled `id` over `composition`, whose
/// predicates the caller vouches for.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn test_binding_of(
    id: GatewayModeProfileIdV1,
    composition: GatewayServeCompositionV1,
) -> GatewayModeBindingV1 {
    let profile = installed_gateway_mode_profile_v1(id)
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error.to_string())));
    GatewayModeBindingV1::new(profile, composition, NonZeroU64::MIN)
}

/// Bind `host`'s store to the compiled `id` over `composition` exactly as
/// [`bind_gateway_mode_v1`] does (bind, attach or rotate, at the store's real
/// epoch), with the ADR-134 §4 host predicates the caller vouches for.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn test_bind_vouched(
    id: GatewayModeProfileIdV1,
    composition: GatewayServeCompositionV1,
    host: &mut ErasureExecutionHostV1,
) -> Result<GatewayModeBindingV1, GatewayModeErrorV1> {
    installed_gateway_mode_profile_v1(id)
        .and_then(|profile| bind_verified(profile, composition, host))
}

/// Attach `host`'s adapter to the binding of `mode`, as `serve` does before
/// it composes a Gateway over a store an earlier process bound.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn test_attach_host(
    mut host: ErasureExecutionHostV1,
    mode: &GatewayModeBindingV1,
) -> ErasureExecutionHostV1 {
    // A store this test left unbound stays unattached; the composition's
    // own `verify_host` then refuses it.
    drop(mode.profile.reference().and_then(|reference| {
        host.gateway_mode_binding()
            .attach_mode_binding(&reference)
            .map_err(GatewayModeErrorV1::Store)
    }));
    host
}

/// Bind an empty unit-test host to the compiled `id` and return its handle,
/// as the first `serve` does.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn test_bound_host(
    host: &mut ErasureExecutionHostV1,
    id: GatewayModeProfileIdV1,
) -> GatewayModeBindingV1 {
    bind_test_store(host.gateway_mode_binding(), id)
        .unwrap_or_else(|error| std::panic::resume_unwind(Box::new(error.to_string())));
    test_binding(id, [])
}

/// Bind an empty unit-test store to the compiled `id`, as the first `serve`
/// does, so offline-writer tests can run against it.
#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
pub(crate) fn bind_test_store(
    store: &mut dyn GatewayModeBindingPortV1,
    id: GatewayModeProfileIdV1,
) -> Result<GatewayModeBindingRecordV1, GatewayModeErrorV1> {
    installed_gateway_mode_profile_v1(id)
        .and_then(|profile| profile.reference())
        .and_then(|reference| {
            store
                .bind_empty_store_mode(GatewayModeBindingHostV1::new().authorize_bind(reference))
                .map_err(GatewayModeErrorV1::Store)
        })
}
