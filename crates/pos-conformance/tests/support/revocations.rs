//! Builds CTP1 revocation sets and remembers their nodes for the trust admission.

use pos_conformance::{
    conformance_revocation_key_v1, ConformanceManifestKindV1, ConformanceManifestTrieV1,
    ConformanceRevocationKindV1, ManifestNodeSourceV1,
};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

/// Every node a test built, owned for the life of the process so that an admission may borrow it.
static ARENA: [OnceLock<Vec<u8>>; 4096] = [const { OnceLock::new() }; 4096];
static NEXT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static NODES: RefCell<Vec<&'static [u8]>> = const { RefCell::new(Vec::new()) };
}

/// Move `node` into the arena, or drop it when the arena is full.
fn keep(node: Vec<u8>) -> Option<&'static [u8]> {
    ARENA
        .get(NEXT.fetch_add(1, Ordering::Relaxed))
        .map(|slot| slot.get_or_init(|| node).as_slice())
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
                nodes.extend(update.nodes.into_values().filter_map(keep));
            });
            update.root
        })
}

/// The nodes of every set this thread built.
#[must_use]
pub fn recorded_nodes() -> Vec<&'static [u8]> {
    NODES.with_borrow(Clone::clone)
}
