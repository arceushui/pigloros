//! The served `GET /v1/authoring-context` discovery resource.
//!
//! Exposes read-only host discovery context for the authenticated Principal
//! under `session.read`: the host's configured governance record identifier,
//! bundled Plugins admitted by the host catalogue, recorded world body
//! identifiers, and the store's monotonic subject-erasure
//! `redaction_generation`.

use ciborium::Value as CborValue;
use pos_core::{CoreError, EntityId, PrincipalRefV1};
use pos_runtime::ScenarioRoomCatalogueV1;
use serde_json::{json, Value};

use crate::{
    mode_profile::GatewaySessionModeV1, world_bodies::MAX_WORLD_BODIES, Gateway, GatewayError,
    GatewayOperationPermitV1,
};

/// The `$id` of the served `AuthoringContext` schema.
const AUTHORING_CONTEXT_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:authoring-context";
/// Domain separator for the canonical CBOR BLAKE3 `provenance.digest`.
const PROVENANCE_DOMAIN: &[u8] = b"PiglorOS.GatewayAuthoringContext.v1\0";
/// I-JSON safe integer ceiling (`2^53 - 1`).
const MAX_SAFE_JSON_INTEGER: u64 = 9_007_199_254_740_991;
/// Maximum admitted plugins disclosed in `admitted_plugins`.
const MAX_ADMITTED_PLUGINS: usize = 32;
/// Maximum byte length of a plugin domain-key identifier.
const MAX_PLUGIN_ID_BYTES: usize = 128;

/// One admitted bundled Plugin sorted for `AuthoringContext.admitted_plugins`.
#[derive(Clone, Debug, Eq, PartialEq)]
struct AdmittedPluginV1 {
    plugin_id: String,
    version: String,
    semver: (u32, u32, u32),
    release_digest: String,
}

/// One catalogue entry as `(plugin_id, version, release_digest)`, validated
/// when the context is built.
type PluginEntryV1 = (String, String, [u8; 32]);

/// Inputs collected under the read permit and store snapshot before validation.
struct AuthoringContextInputV1 {
    principal: PrincipalRefV1,
    session_generation: u64,
    redaction_generation: u64,
    world_bodies_head: u64,
    mode: GatewaySessionModeV1,
    governance_record_id: Option<EntityId>,
    admitted_plugins: Vec<PluginEntryV1>,
    world_bodies: Vec<EntityId>,
}

/// One validated `AuthoringContext` snapshot ready for JSON serialization.
struct GatewayAuthoringContextV1 {
    principal: PrincipalRefV1,
    generation: u64,
    redaction_generation: u64,
    mode: GatewaySessionModeV1,
    governance_record_id: Option<EntityId>,
    admitted_plugins: Vec<AdmittedPluginV1>,
    world_bodies: Vec<String>,
}

impl GatewayAuthoringContextV1 {
    fn build(input: AuthoringContextInputV1) -> Result<Self, GatewayError> {
        let generation = checked_generation(
            input.session_generation,
            input.redaction_generation,
            input.world_bodies_head,
        )
        .ok_or_else(|| {
            GatewayError::Store(CoreError::Storage(
                "authoring context generation exceeds safe integer bound".to_owned(),
            ))
        })?;
        let world_bodies = canonical_world_bodies(&input.world_bodies)?;
        let admitted_plugins = canonical_admitted_plugins(
            input
                .admitted_plugins
                .iter()
                .map(|(id, version, digest)| (id.as_str(), version.as_str(), *digest)),
        )?;
        Ok(Self {
            principal: input.principal,
            generation,
            redaction_generation: input.redaction_generation,
            mode: input.mode,
            governance_record_id: input.governance_record_id,
            admitted_plugins,
            world_bodies,
        })
    }

    fn to_json(&self) -> Value {
        let id = ulid::Ulid::from_bytes(*self.principal.principal_id()).to_string();
        let digest = self.provenance_digest(&id);
        let plugins = self
            .admitted_plugins
            .iter()
            .map(|plugin| {
                json!({
                    "plugin_id": plugin.plugin_id,
                    "version": plugin.version,
                    "release_digest": plugin.release_digest,
                })
            })
            .collect::<Vec<_>>();
        json!({
            "schema_id": AUTHORING_CONTEXT_SCHEMA_ID,
            "id": id,
            "generation": self.generation,
            "redaction_generation": self.redaction_generation,
            "provenance": {
                "digest": digest,
                "origin": "host-derived",
            },
            "mode_profile": self.mode.mode_profile_disclosure(),
            "execution_profile": {
                "profile_kind": "epf1",
                "state": "unavailable",
                "reason": "not-installed",
            },
            "availability": {"state": "available", "withheld": []},
            "governance_record_id": self.governance_record_id.map(|record| record.to_string()),
            "admitted_plugins": plugins,
            "world_bodies": self.world_bodies,
        })
    }

    fn provenance_digest(&self, id: &str) -> String {
        let (mode_profile_digest, binding_epoch) = self.mode.provenance_fields();
        let governance = self.governance_record_id.map_or(CborValue::Null, |record| {
            CborValue::Text(record.to_string())
        });
        let plugins = self
            .admitted_plugins
            .iter()
            .map(|plugin| {
                CborValue::Array(vec![
                    CborValue::Text(plugin.plugin_id.clone()),
                    CborValue::Text(plugin.version.clone()),
                    CborValue::Text(plugin.release_digest.clone()),
                ])
            })
            .collect();
        let bodies = self
            .world_bodies
            .iter()
            .map(|body| CborValue::Text(body.clone()))
            .collect();
        let payload = CborValue::Array(vec![
            CborValue::Text(id.to_owned()),
            CborValue::Integer(self.generation.into()),
            CborValue::Integer(self.redaction_generation.into()),
            CborValue::Text(mode_profile_digest.to_owned()),
            CborValue::Integer(binding_epoch.into()),
            governance,
            CborValue::Array(plugins),
            CborValue::Array(bodies),
        ]);
        let mut cbor_bytes = Vec::new();
        drop(ciborium::ser::into_writer(&payload, &mut cbor_bytes));
        let mut hasher = blake3::Hasher::new();
        hasher.update(PROVENANCE_DOMAIN);
        hasher.update(&cbor_bytes);
        hasher.finalize().to_hex().to_string()
    }
}

/// Parse a strict `SemVer` 2.0.0 core string with no leading zeros and at most
/// 9 digits per numeric component.
fn parse_semver_component(part: &str) -> Option<u32> {
    if part.is_empty() || part.len() > 9 || (part.len() > 1 && part.starts_with('0')) {
        return None;
    }
    let mut value: u32 = 0;
    for byte in part.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + u32::from(byte - b'0');
    }
    Some(value)
}

fn parse_strict_semver_core(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.split('.');
    let major = parse_semver_component(parts.next()?)?;
    let minor = parse_semver_component(parts.next()?)?;
    let patch = parse_semver_component(parts.next()?)?;
    parts.next().is_none().then_some((major, minor, patch))
}

fn checked_generation(
    session_generation: u64,
    redaction_generation: u64,
    world_bodies_head: u64,
) -> Option<u64> {
    if redaction_generation > MAX_SAFE_JSON_INTEGER {
        return None;
    }
    session_generation
        .checked_add(redaction_generation)
        .and_then(|total| total.checked_add(world_bodies_head))
        .filter(|total| *total <= MAX_SAFE_JSON_INTEGER)
}

fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .map(|digit| char::from(DIGITS[usize::from(digit)]))
        .collect()
}

fn canonical_admitted_plugins<'a>(
    entries: impl IntoIterator<Item = (&'a str, &'a str, [u8; 32])>,
) -> Result<Vec<AdmittedPluginV1>, GatewayError> {
    let mut plugins = Vec::new();
    for (plugin_id, version, release_digest) in entries {
        if plugin_id.is_empty() || plugin_id.len() > MAX_PLUGIN_ID_BYTES {
            return Err(GatewayError::Store(CoreError::Storage(
                "admitted plugin identifier is out of bounds".to_owned(),
            )));
        }
        let semver = parse_strict_semver_core(version).ok_or_else(|| {
            GatewayError::Store(CoreError::Storage(
                "admitted plugin version is not strict SemVer core".to_owned(),
            ))
        })?;
        plugins.push(AdmittedPluginV1 {
            plugin_id: plugin_id.to_owned(),
            version: version.to_owned(),
            semver,
            release_digest: hex_bytes(&release_digest),
        });
    }
    if plugins.len() > MAX_ADMITTED_PLUGINS {
        return Err(GatewayError::Store(CoreError::Storage(
            "admitted plugin count exceeds contract bound".to_owned(),
        )));
    }
    plugins.sort_by(|left, right| {
        left.plugin_id
            .as_bytes()
            .cmp(right.plugin_id.as_bytes())
            .then_with(|| left.semver.cmp(&right.semver))
    });
    if plugins
        .windows(2)
        .any(|pair| pair[0].plugin_id == pair[1].plugin_id && pair[0].semver == pair[1].semver)
    {
        return Err(GatewayError::Store(CoreError::Storage(
            "admitted plugin catalogue contains duplicate entries".to_owned(),
        )));
    }
    Ok(plugins)
}

fn catalogue_plugins(catalogue: &ScenarioRoomCatalogueV1) -> Vec<PluginEntryV1> {
    catalogue
        .plugins()
        .map(|(plugin_id, version, digest)| {
            (plugin_id.to_owned(), version.to_owned(), *digest.as_bytes())
        })
        .collect()
}

fn canonical_world_bodies(bodies: &[EntityId]) -> Result<Vec<String>, GatewayError> {
    let mut sorted = bodies.iter().map(ToString::to_string).collect::<Vec<_>>();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.len() > MAX_WORLD_BODIES {
        return Err(GatewayError::Store(CoreError::Storage(
            "world bodies count exceeds contract bound".to_owned(),
        )));
    }
    Ok(sorted)
}

impl Gateway {
    /// The read-only authoring discovery context for the Principal whose
    /// `permit` admitted `session.read`.
    ///
    /// # Errors
    /// Returns [`GatewayError::AuthorizationUnavailable`] when the Gateway has
    /// no bound authorization context, or a store error when the snapshot
    /// cannot be read or exceeds contract bounds.
    pub(crate) async fn authoring_context_v1(
        &self,
        permit: &GatewayOperationPermitV1,
    ) -> Result<Value, GatewayError> {
        let (principal, session_generation, mode, governance_record_id) = permit
            .decision()
            .zip(self.authorization.as_deref())
            .and_then(|(decision, authorization)| {
                authorization.authoring_context_authority(decision)
            })
            .ok_or(GatewayError::AuthorizationUnavailable)?;
        let snapshot = self.store.authoring_context_snapshot().await?;
        let catalogue = crate::scenario_room::room_catalogue();
        let admitted_plugins = catalogue_plugins(&catalogue);
        GatewayAuthoringContextV1::build(AuthoringContextInputV1 {
            principal,
            session_generation,
            redaction_generation: snapshot.redaction_generation,
            world_bodies_head: snapshot.world_bodies_head,
            mode,
            governance_record_id,
            admitted_plugins,
            world_bodies: snapshot.world_bodies,
        })
        .map(|context| context.to_json())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
