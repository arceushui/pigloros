//! Producer half of the OCI release closure. Lays out role-labelled blobs in canonical
//! verifier order and returns only what [`verify_oci_closure_v1()`] accepts; `pmf1` is opaque.

use std::collections::BTreeMap;

use crate::oci::{
    verify_oci_closure_v1, BundleAddressV1, ReleaseSourceErrorV1, VerifiedReleaseBundleV1,
};
use crate::{
    sha256_digest, ARTIFACT_TYPE, COMPONENT_MEDIA_TYPE, EMPTY_CONFIG_BYTES, EMPTY_CONFIG_DIGEST,
    EMPTY_CONFIG_MEDIA_TYPE, LICENCE_MEDIA_TYPE, MANIFEST_MEDIA_TYPE, MIGRATION_FIXTURE_MEDIA_TYPE,
    PMF1_MEDIA_TYPE, PROVENANCE_MEDIA_TYPE, SBOM_MEDIA_TYPE, SCHEMA_MEDIA_TYPE, WIT_MEDIA_TYPE,
};

/// Members of digest-addressed roles (`schemas`, `licences`, `migration_fixtures`) may be
/// given in any order; the builder sorts them by digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseClosureInputV1<'a> {
    pub pmf1: &'a [u8],
    pub component: &'a [u8],
    pub wit: &'a [u8],
    pub schemas: Vec<&'a [u8]>,
    pub provenance: &'a [u8],
    pub sbom: &'a [u8],
    pub licences: Vec<&'a [u8]>,
    pub migration_fixtures: Vec<&'a [u8]>,
}

struct Layer<'a> {
    member: String,
    media_type: &'static str,
    bytes: &'a [u8],
}

/// Build the OCI manifest, its address and every blob of one release closure
/// and return the closure [`verify_oci_closure_v1()`] verified.
///
/// The manifest is the canonical (JCS) JSON the verifier requires: sorted
/// keys, no whitespace, the fixed empty config, and layers in role order with
/// digest-addressed roles ordered by digest.
///
/// # Errors
/// Returns the verifier's closed error for a closure it would reject: an empty
/// or oversized member, a duplicate digest (including identical bytes under two
/// roles), a role count outside its V1 bound, or a closure whose manifest or
/// total size exceeds a V1 bound.
pub fn build_oci_closure_v1(
    input: &ReleaseClosureInputV1<'_>,
) -> Result<VerifiedReleaseBundleV1, ReleaseSourceErrorV1> {
    let mut layers = vec![
        fixed("pmf1", PMF1_MEDIA_TYPE, input.pmf1),
        fixed("component", COMPONENT_MEDIA_TYPE, input.component),
        fixed("wit", WIT_MEDIA_TYPE, input.wit),
    ];
    layers.extend(addressed("schema/", SCHEMA_MEDIA_TYPE, &input.schemas));
    layers.push(fixed("provenance", PROVENANCE_MEDIA_TYPE, input.provenance));
    layers.push(fixed("sbom", SBOM_MEDIA_TYPE, input.sbom));
    layers.extend(addressed("licence/", LICENCE_MEDIA_TYPE, &input.licences));
    layers.extend(addressed(
        "migration-fixture/",
        MIGRATION_FIXTURE_MEDIA_TYPE,
        &input.migration_fixtures,
    ));
    let mut blobs = BTreeMap::new();
    blobs.insert(EMPTY_CONFIG_DIGEST.to_owned(), EMPTY_CONFIG_BYTES.to_vec());
    let mut descriptors = Vec::with_capacity(layers.len());
    for layer in layers {
        let digest = sha256_digest(layer.bytes);
        descriptors.push(serde_json::json!({
            "annotations": {"org.pigloros.plugin.member": layer.member},
            "digest": digest,
            "mediaType": layer.media_type,
            "size": layer.bytes.len(),
        }));
        blobs.insert(digest, layer.bytes.to_vec());
    }
    // `Value::to_string` is the verifier's own canonical serialization.
    let manifest = serde_json::json!({
        "artifactType": ARTIFACT_TYPE,
        "config": {
            "digest": EMPTY_CONFIG_DIGEST,
            "mediaType": EMPTY_CONFIG_MEDIA_TYPE,
            "size": EMPTY_CONFIG_BYTES.len(),
        },
        "layers": descriptors,
        "mediaType": MANIFEST_MEDIA_TYPE,
        "schemaVersion": 2,
    })
    .to_string()
    .into_bytes();
    let address = BundleAddressV1::new(sha256_digest(&manifest), manifest.len() as u64)?;
    verify_oci_closure_v1(address, manifest, blobs)
}

fn fixed<'a>(member: &str, media_type: &'static str, bytes: &'a [u8]) -> Layer<'a> {
    Layer {
        member: member.to_owned(),
        media_type,
        bytes,
    }
}

fn addressed<'a>(prefix: &str, media_type: &'static str, members: &[&'a [u8]]) -> Vec<Layer<'a>> {
    let mut layers = members
        .iter()
        .map(|&bytes| (sha256_digest(bytes), bytes))
        .collect::<Vec<_>>();
    layers.sort_by(|left, right| left.0.cmp(&right.0));
    layers
        .into_iter()
        .map(|(digest, bytes)| Layer {
            member: format!("{prefix}{}", &digest["sha256:".len()..]),
            media_type,
            bytes,
        })
        .collect()
}
