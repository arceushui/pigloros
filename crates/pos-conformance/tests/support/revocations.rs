//! Builds CTP1 revocation sets and remembers their nodes for the trust admission.

use pos_conformance::{
    conformance_revocation_key_v1, ConformanceManifestKindV1, ConformanceManifestTrieV1,
    ConformanceRevocationKindV1, ManifestNodeSourceV1,
};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;

thread_local! {
    static NODES: RefCell<Vec<&'static [u8]>> = const { RefCell::new(Vec::new()) };
}

struct NoNodes;

impl ManifestNodeSourceV1 for NoNodes {
    type Error = Infallible;

    fn node(&self, _digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Self::Error> {
        Ok(None)
    }
}

/// The root of the revocation set holding `entries`, whose nodes this thread remembers.
#[must_use]
pub fn revoke(entries: &[(ConformanceRevocationKindV1, [u8; 32])]) -> Option<[u8; 32]> {
    let inserts: BTreeMap<Vec<u8>, [u8; 32]> = entries
        .iter()
        .map(|(kind, digest)| (conformance_revocation_key_v1(*kind, digest), [0; 32]))
        .collect();
    let trie = ConformanceManifestTrieV1 {
        kind: ConformanceManifestKindV1::RevocationSet,
        source: &NoNodes,
    };
    trie.apply(None, &inserts, &BTreeSet::new())
        .ok()
        .and_then(|update| {
            NODES.with_borrow_mut(|nodes| {
                nodes.extend(update.nodes.into_values().map(|node| &*node.leak()));
            });
            update.root
        })
}

/// The nodes of every set this thread built, leaked so that an admission may borrow them.
#[must_use]
pub fn recorded_nodes() -> Vec<&'static [u8]> {
    NODES.with_borrow(Clone::clone)
}
