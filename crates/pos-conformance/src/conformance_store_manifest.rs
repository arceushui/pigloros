//! The CSN1 Merkle trie that binds a set of byte-string keys to one root digest.
//!
//! Each key maps to a 32-byte value. A key's first byte is its space, which fixes its length, and
//! its bytes are its path. Every node is the exact deterministic-CBOR array
//!
//! ```text
//! [ "CSN1", 1, depth, [[label, child], ...], record_digest ]
//! child = [0, node_digest] | [1, key, value]
//! ```
//!
//! `record_digest` is BLAKE3 over `PiglorOS.ConformanceStoreManifestNode.v1`, one NUL byte and the
//! canonical array of the earlier fields. It is the digest a parent names the node by. A key that
//! is alone in its subtree is a leaf, so the root depends only on the set of keys and values.
//! The empty set has no root. Nodes are never changed: an update returns the new nodes to write.

use ciborium::value::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

/// Largest encoded manifest node (64 KiB, inclusive).
pub const MAX_STORE_MANIFEST_NODE_BYTES_V1: usize = 64 * 1024;

const MAGIC: &str = "CSN1";
const DOMAIN: &[u8] = b"PiglorOS.ConformanceStoreManifestNode.v1";
/// The node record, its entry list, one entry, one child and the child's scalars.
const MAX_NESTING_DEPTH: u8 = 4;
/// One entry for every label byte.
const MAX_ENTRIES: u64 = 256;

type Entries = BTreeMap<u8, Child>;
/// The new value of each changed key, or `None` for a deletion.
type Changes = BTreeMap<Vec<u8>, Option<[u8; 32]>>;
type Leaves = BTreeMap<Vec<u8>, [u8; 32]>;
type Nodes = BTreeMap<[u8; 32], Vec<u8>>;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Child {
    Node([u8; 32]),
    Leaf(Vec<u8>, [u8; 32]),
}

/// Which key spaces a trie holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConformanceManifestKindV1 {
    /// The store manifest: spaces 0 to 2 (34-byte keys), 3 (66) and 5 (65).
    StoreManifest,
    /// A trust policy's revocation set: space 4 (34-byte keys) with all-zero values.
    RevocationSet,
}

/// Where the nodes of a trie are read from.
pub trait ManifestNodeSourceV1 {
    /// Why a read failed.
    type Error;

    /// The bytes of the node named `digest`, or `None` when the source has none.
    ///
    /// # Errors
    /// Returns the source's own error when the read fails.
    fn node(&self, digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Self::Error>;
}

/// Why a trie operation was refused.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ConformanceManifestErrorV1<E> {
    /// The node source failed.
    #[error("the manifest node source failed: {0}")]
    Source(E),
    /// A named node is absent, or the record under its name is another well-formed node.
    #[error("a named manifest node is absent or differs")]
    NodeMismatch([u8; 32]),
    /// A node is oversized, does not decode, or breaks a node rule.
    #[error("invalid manifest node")]
    NodeInvalid,
    /// A key, prefix or value passed by the caller does not belong in this trie.
    #[error("invalid manifest key or value")]
    EntryInvalid,
}

/// The result of one update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConformanceManifestUpdateV1 {
    /// The new root, or `None` when no key is left.
    pub root: Option<[u8; 32]>,
    /// The nodes to write, as bytes by node digest.
    ///
    /// They are the nodes of the new root that the old one did not have on the same path.
    pub nodes: BTreeMap<[u8; 32], Vec<u8>>,
}

/// The keys on which two roots differ.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConformanceManifestDiffV1 {
    /// Keys only the new root holds, with their values.
    pub added: BTreeMap<Vec<u8>, [u8; 32]>,
    /// Keys only the old root holds, with their values.
    pub removed: BTreeMap<Vec<u8>, [u8; 32]>,
    /// Keys both roots hold with different values, as `(old, new)`.
    pub changed: BTreeMap<Vec<u8>, ([u8; 32], [u8; 32])>,
}

/// The operations on the tries of one kind over one node source.
#[derive(Debug)]
pub struct ConformanceManifestTrieV1<'a, S> {
    /// The key spaces of the trie.
    pub kind: ConformanceManifestKindV1,
    /// Where its nodes are read from.
    pub source: &'a S,
}

impl<S: ManifestNodeSourceV1> ConformanceManifestTrieV1<'_, S> {
    /// The value of `key` under `root`, if any. Reads at most one node per key byte.
    ///
    /// # Errors
    /// Returns `EntryInvalid` for a key outside the trie's spaces, or the error of a node read.
    pub fn lookup(
        &self,
        root: Option<[u8; 32]>,
        key: &[u8],
    ) -> Result<Option<[u8; 32]>, ConformanceManifestErrorV1<S::Error>> {
        if !self.is_key(key) {
            return Err(ConformanceManifestErrorV1::EntryInvalid);
        }
        let Some(mut digest) = root else {
            return Ok(None);
        };
        let mut depth = 0;
        loop {
            match self.load(&digest, &key[..depth])?.remove(&key[depth]) {
                Some(Child::Node(next)) => digest = next,
                Some(Child::Leaf(found, value)) => return Ok((found == key).then_some(value)),
                None => return Ok(None),
            }
            depth += 1;
        }
    }

    /// Delete `deletes`, then insert `inserts`, under `root`.
    ///
    /// Deleting an absent key changes nothing, and an insertion replaces the value of a present
    /// key. Only the nodes on the changed paths are read.
    ///
    /// # Errors
    /// Returns `EntryInvalid` for a key or value that does not belong in the trie, or the error
    /// of a node read.
    pub fn apply(
        &self,
        root: Option<[u8; 32]>,
        inserts: &BTreeMap<Vec<u8>, [u8; 32]>,
        deletes: &BTreeSet<Vec<u8>>,
    ) -> Result<ConformanceManifestUpdateV1, ConformanceManifestErrorV1<S::Error>> {
        let mut changes: Changes = deletes.iter().map(|key| (key.clone(), None)).collect();
        changes.extend(
            inserts
                .iter()
                .map(|(key, value)| (key.clone(), Some(*value))),
        );
        if !changes.keys().all(|key| self.is_key(key))
            || !inserts
                .values()
                .all(|value| value_allowed(self.kind, value))
        {
            return Err(ConformanceManifestErrorV1::EntryInvalid);
        }
        let mut entries = root
            .map(|digest| self.load(&digest, &[]))
            .transpose()?
            .unwrap_or_default();
        let mut nodes = Nodes::new();
        self.merge(&mut entries, &[], changes, &mut nodes)?;
        let root = (!entries.is_empty()).then(|| seal(root, 0, &entries, &mut nodes));
        Ok(ConformanceManifestUpdateV1 { root, nodes })
    }

    /// Every key under `root` that starts with `prefix`, with its value, in ascending order.
    ///
    /// Only the nodes of that subtree and the path to it are read.
    ///
    /// # Errors
    /// Returns `EntryInvalid` for a prefix no key of the trie can start with, or the error of a
    /// node read.
    pub fn enumerate(
        &self,
        root: Option<[u8; 32]>,
        prefix: &[u8],
    ) -> Result<Leaves, ConformanceManifestErrorV1<S::Error>> {
        if !prefix.first().is_none_or(|&space| {
            key_length(self.kind, space).is_some_and(|length| prefix.len() <= length)
        }) {
            return Err(ConformanceManifestErrorV1::EntryInvalid);
        }
        let mut found = Leaves::new();
        self.collect(root.map(Child::Node), &[], prefix, &mut found)?;
        Ok(found)
    }

    /// The keys added, removed and changed from `old` to `new`.
    ///
    /// Subtrees with equal digests are not read.
    ///
    /// # Errors
    /// Returns the error of a node read.
    pub fn diff(
        &self,
        old: Option<[u8; 32]>,
        new: Option<[u8; 32]>,
    ) -> Result<ConformanceManifestDiffV1, ConformanceManifestErrorV1<S::Error>> {
        let mut diff = ConformanceManifestDiffV1::default();
        self.diff_below(old.map(Child::Node), new.map(Child::Node), &[], &mut diff)?;
        Ok(diff)
    }

    /// Whether `new` holds every entry `old` holds.
    ///
    /// Only nodes on the way to an entry of `old` are read: not a subtree both roots share or one
    /// only `new` has, and nothing under a subtree that is gone.
    pub(crate) fn keeps(
        &self,
        old: Option<[u8; 32]>,
        new: Option<[u8; 32]>,
    ) -> Result<bool, ConformanceManifestErrorV1<S::Error>> {
        old.map_or(Ok(true), |old| {
            self.keeps_below(Child::Node(old), new.map(Child::Node).as_ref(), &[])
        })
    }

    fn keeps_below(
        &self,
        old: Child,
        new: Option<&Child>,
        path: &[u8],
    ) -> Result<bool, ConformanceManifestErrorV1<S::Error>> {
        if new == Some(&old) {
            return Ok(true);
        }
        // Nothing or another lone leaf is here. A node below the root holds at least two keys,
        // so neither holds all of `old`.
        let Some(Child::Node(new)) = new else {
            return Ok(false);
        };
        let before = match old {
            Child::Node(old) => self.load(&old, path)?,
            Child::Leaf(key, value) => Entries::from([(key[path.len()], Child::Leaf(key, value))]),
        };
        let after = self.load(new, path)?;
        let mut kept = true;
        for (label, child) in before {
            let below = [path, &[label]].concat();
            kept &= self.keeps_below(child, after.get(&label), &below)?;
        }
        Ok(kept)
    }

    fn is_key(&self, key: &[u8]) -> bool {
        key.first().and_then(|&space| key_length(self.kind, space)) == Some(key.len())
    }

    /// Read the node named `digest` that sits at `path`.
    fn load(
        &self,
        digest: &[u8; 32],
        path: &[u8],
    ) -> Result<Entries, ConformanceManifestErrorV1<S::Error>> {
        let bytes = self
            .source
            .node(digest)
            .map_err(ConformanceManifestErrorV1::Source)?
            .ok_or(ConformanceManifestErrorV1::NodeMismatch(*digest))?;
        let (found, depth, entries) =
            decode(self.kind, &bytes).ok_or(ConformanceManifestErrorV1::NodeInvalid)?;
        // Another node is reported as such, whether or not it would fit this path.
        if found != *digest {
            return Err(ConformanceManifestErrorV1::NodeMismatch(*digest));
        }
        if fits_path(self.kind, path, depth, &entries) {
            Ok(entries)
        } else {
            Err(ConformanceManifestErrorV1::NodeInvalid)
        }
    }

    /// Apply `changes`, whose keys all start with `path`, to the entries of the node there.
    fn merge(
        &self,
        entries: &mut Entries,
        path: &[u8],
        changes: Changes,
        nodes: &mut Nodes,
    ) -> Result<(), ConformanceManifestErrorV1<S::Error>> {
        let mut groups: BTreeMap<u8, Changes> = BTreeMap::new();
        for (key, value) in changes {
            groups
                .entry(key[path.len()])
                .or_default()
                .insert(key, value);
        }
        for (label, group) in groups {
            let below = [path, &[label]].concat();
            if let Some(child) = self.update(entries.remove(&label), &below, group, nodes)? {
                entries.insert(label, child);
            }
        }
        Ok(())
    }

    /// The child that replaces `old` at `path` once `changes` are applied to it.
    fn update(
        &self,
        old: Option<Child>,
        path: &[u8],
        mut changes: Changes,
        nodes: &mut Nodes,
    ) -> Result<Option<Child>, ConformanceManifestErrorV1<S::Error>> {
        let (previous, mut entries) = match old {
            Some(Child::Node(digest)) => (Some(digest), self.load(&digest, path)?),
            leaf => {
                if let Some(Child::Leaf(key, value)) = leaf {
                    changes.entry(key).or_insert(Some(value));
                }
                changes.retain(|_, value| value.is_some());
                if changes.len() < 2 {
                    return Ok(changes
                        .into_iter()
                        .next()
                        .and_then(|(key, value)| value.map(|value| Child::Leaf(key, value))));
                }
                (None, Entries::new())
            }
        };
        self.merge(&mut entries, path, changes, nodes)?;
        Ok(match entries.first_key_value() {
            None => None,
            Some((_, Child::Leaf(key, value))) if entries.len() == 1 => {
                Some(Child::Leaf(key.clone(), *value))
            }
            Some(_) => Some(Child::Node(seal(previous, path.len(), &entries, nodes))),
        })
    }

    /// Add to `found` every leaf at or below `child` whose key starts with `prefix`.
    fn collect(
        &self,
        child: Option<Child>,
        path: &[u8],
        prefix: &[u8],
        found: &mut Leaves,
    ) -> Result<(), ConformanceManifestErrorV1<S::Error>> {
        match child {
            None => {}
            Some(Child::Leaf(key, value)) => {
                if key.starts_with(prefix) {
                    found.insert(key, value);
                }
            }
            Some(Child::Node(digest)) => {
                for (label, next) in self.load(&digest, path)? {
                    let below = [path, &[label]].concat();
                    if below.iter().zip(prefix).all(|(have, want)| have == want) {
                        self.collect(Some(next), &below, prefix, found)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn diff_below(
        &self,
        old: Option<Child>,
        new: Option<Child>,
        path: &[u8],
        diff: &mut ConformanceManifestDiffV1,
    ) -> Result<(), ConformanceManifestErrorV1<S::Error>> {
        if old == new {
            return Ok(());
        }
        if let (Some(Child::Node(old)), Some(Child::Node(new))) = (&old, &new) {
            let mut before = self.load(old, path)?;
            for (label, next) in self.load(new, path)? {
                let below = [path, &[label]].concat();
                self.diff_below(before.remove(&label), Some(next), &below, diff)?;
            }
            for (label, gone) in before {
                let below = [path, &[label]].concat();
                self.diff_below(Some(gone), None, &below, diff)?;
            }
            return Ok(());
        }
        let mut before = Leaves::new();
        self.collect(old, path, &[], &mut before)?;
        let mut after = Leaves::new();
        self.collect(new, path, &[], &mut after)?;
        for (key, value) in after {
            match before.remove(&key) {
                None => {
                    diff.added.insert(key, value);
                }
                Some(old) if old != value => {
                    diff.changed.insert(key, (old, value));
                }
                Some(_) => {}
            }
        }
        diff.removed.append(&mut before);
        Ok(())
    }
}

/// The length of every key of `space`, or `None` when the trie does not hold that space.
const fn key_length(kind: ConformanceManifestKindV1, space: u8) -> Option<usize> {
    match (kind, space) {
        (ConformanceManifestKindV1::StoreManifest, 0..=2)
        | (ConformanceManifestKindV1::RevocationSet, 4) => Some(34),
        (ConformanceManifestKindV1::StoreManifest, 3) => Some(66),
        (ConformanceManifestKindV1::StoreManifest, 5) => Some(65),
        _ => None,
    }
}

fn value_allowed(kind: ConformanceManifestKindV1, value: &[u8; 32]) -> bool {
    kind == ConformanceManifestKindV1::StoreManifest || *value == [0; 32]
}

/// The exact bytes and the digest of a node.
fn encode(depth: usize, entries: &Entries) -> (Vec<u8>, [u8; 32]) {
    let mut encoder = crate::GovernanceEncoder::array(4);
    encoder.text(MAGIC);
    encoder.uint(1);
    encoder.uint(depth as u64);
    encoder.open_array(entries.len());
    for (label, child) in entries {
        encoder.open_array(2);
        encoder.uint(u64::from(*label));
        match child {
            Child::Node(digest) => {
                encoder.open_array(2);
                encoder.uint(0);
                encoder.bytes(digest);
            }
            Child::Leaf(key, value) => {
                encoder.open_array(3);
                encoder.uint(1);
                encoder.bytes(key);
                encoder.bytes(value);
            }
        }
    }
    let digest = crate::domain_digest(DOMAIN, &encoder.out);
    // The stored array holds one item more than the digest covers: the digest itself.
    encoder.out[0] += 1;
    encoder.bytes(&digest);
    (encoder.out, digest)
}

/// Encode a node, keeping its bytes unless it is the node `previous` already names.
fn seal(
    previous: Option<[u8; 32]>,
    depth: usize,
    entries: &Entries,
    nodes: &mut Nodes,
) -> [u8; 32] {
    let (bytes, digest) = encode(depth, entries);
    if previous != Some(digest) {
        nodes.insert(digest, bytes);
    }
    digest
}

/// The record digest, depth and entries of a well-formed node record: the exact canonical bytes
/// of a node that keeps every rule not depending on where it sits.
fn decode(kind: ConformanceManifestKindV1, bytes: &[u8]) -> Option<([u8; 32], usize, Entries)> {
    let (depth, entries) = parse_node(bytes)?;
    // Re-encoding settles the magic, version, label order, child tags, spare items, record
    // digest and shortest form in one comparison.
    let (canonical, digest) = encode(depth, &entries);
    (canonical == bytes && keeps_node_rules(kind, depth, &entries))
        .then_some((digest, depth, entries))
}

/// The depth and entries that node bytes claim, without checking them.
fn parse_node(bytes: &[u8]) -> Option<(usize, Entries)> {
    if bytes.get(MAX_STORE_MANIFEST_NODE_BYTES_V1).is_some() {
        return None;
    }
    crate::preflight_array_cbor(bytes, MAX_NESTING_DEPTH, MAX_ENTRIES, false).ok()?;
    let value: Value = ciborium::from_reader(bytes).ok()?;
    let [_, _, depth, list, _]: [Value; 5] = value.into_array().ok()?.try_into().ok()?;
    let depth = usize::try_from(depth.into_integer().ok()?).ok()?;
    let entries = list
        .into_array()
        .ok()?
        .into_iter()
        .map(parse_entry)
        .collect::<Option<Entries>>()?;
    Some((depth, entries))
}

/// The length of the longest key a trie of `kind` holds.
const fn longest_key(kind: ConformanceManifestKindV1) -> usize {
    match kind {
        ConformanceManifestKindV1::StoreManifest => 66,
        ConformanceManifestKindV1::RevocationSet => 34,
    }
}

/// The rules a node at `depth` keeps wherever it sits.
fn keeps_node_rules(kind: ConformanceManifestKindV1, depth: usize, entries: &Entries) -> bool {
    let lone_leaf = depth > 0
        && entries.len() == 1
        && entries
            .values()
            .all(|child| matches!(child, Child::Leaf(..)));
    !entries.is_empty()
        && !lone_leaf
        && entries
            .iter()
            .all(|(&label, child)| keeps_entry_rules(kind, depth, label, child))
        // A leaf tells one path to the node, and every entry has to fit it.
        && entries
            .values()
            .find_map(|child| match child {
                Child::Leaf(key, _) => Some(&key[..depth]),
                Child::Node(_) => None,
            })
            .is_none_or(|path| fits_path(kind, path, depth, entries))
}

fn keeps_entry_rules(
    kind: ConformanceManifestKindV1,
    depth: usize,
    label: u8,
    child: &Child,
) -> bool {
    match child {
        // A root label is a space. A child node branches on a key byte, so below the root it is
        // never deeper than the last byte of the longest key.
        Child::Node(_) if depth == 0 => key_length(kind, label).is_some(),
        Child::Node(_) => depth < longest_key(kind) - 1,
        Child::Leaf(key, value) => {
            key.first().and_then(|&space| key_length(kind, space)) == Some(key.len())
                && key.get(depth) == Some(&label)
                && value_allowed(kind, value)
        }
    }
}

fn parse_entry(entry: Value) -> Option<(u8, Child)> {
    let [label, child]: [Value; 2] = entry.into_array().ok()?.try_into().ok()?;
    let label = u8::try_from(label.into_integer().ok()?).ok()?;
    let mut parts = child.into_array().ok()?.into_iter().skip(1);
    let child = match (parts.next()?, parts.next()) {
        (digest, None) => Child::Node(parse_digest(digest)?),
        (key, Some(value)) => Child::Leaf(key.into_bytes().ok()?, parse_digest(value)?),
    };
    Some((label, child))
}

fn parse_digest(value: Value) -> Option<[u8; 32]> {
    value.into_bytes().ok()?.try_into().ok()
}

/// Whether a well-formed node at `depth` may sit at `path`.
fn fits_path(
    kind: ConformanceManifestKindV1,
    path: &[u8],
    depth: usize,
    entries: &Entries,
) -> bool {
    depth == path.len()
        && path.first().is_none_or(|&space| {
            entries.values().all(|child| match child {
                Child::Node(_) => key_length(kind, space).is_some_and(|length| depth + 1 < length),
                Child::Leaf(key, _) => key.starts_with(path),
            })
        })
}

#[cfg(test)]
mod tests {
    use super::{
        BTreeMap, BTreeSet, ConformanceManifestErrorV1, ConformanceManifestKindV1,
        ConformanceManifestTrieV1, Cow, ManifestNodeSourceV1, Nodes,
    };
    use std::convert::Infallible;

    struct Stored(Nodes);

    impl ManifestNodeSourceV1 for Stored {
        type Error = Infallible;

        fn node(&self, digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Infallible> {
            Ok(self
                .0
                .get(digest)
                .map(|bytes| Cow::Borrowed(bytes.as_slice())))
        }
    }

    /// A space 4 key whose path branches on `first` and then on `second`.
    fn key((first, second): (u8, u8)) -> Vec<u8> {
        let mut key = vec![0; 34];
        key[0] = 4;
        key[2] = first;
        key[3] = second;
        key
    }

    type TestResult = Result<(), ConformanceManifestErrorV1<Infallible>>;

    #[test]
    fn a_set_is_kept_exactly_when_the_newer_one_holds_all_of_it() -> TestResult {
        let sets: [&[(u8, u8)]; 7] = [
            &[],
            &[(1, 1)],
            &[(1, 1), (1, 2)],
            &[(1, 1), (2, 1)],
            &[(1, 2), (2, 1)],
            &[(1, 1), (1, 2), (2, 1)],
            &[(1, 3)],
        ];
        let kind = ConformanceManifestKindV1::RevocationSet;
        let empty = Stored(Nodes::new());
        let mut nodes = Nodes::new();
        let mut roots = Vec::new();
        for set in sets {
            let inserts: BTreeMap<_, _> = set.iter().map(|&one| (key(one), [0; 32])).collect();
            let trie = ConformanceManifestTrieV1 {
                kind,
                source: &empty,
            };
            let update = trie.apply(None, &inserts, &BTreeSet::new())?;
            nodes.extend(update.nodes);
            roots.push(update.root);
        }
        let stored = Stored(nodes);
        let trie = ConformanceManifestTrieV1 {
            kind,
            source: &stored,
        };
        for (old, old_set) in roots.iter().zip(sets) {
            for (new, new_set) in roots.iter().zip(sets) {
                let holds = old_set.iter().all(|one| new_set.contains(one));
                assert_eq!(trie.keeps(*old, *new), Ok(holds), "{old_set:?} {new_set:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_newer_set_is_read_only_against_an_older_one() -> TestResult {
        let kind = ConformanceManifestKindV1::RevocationSet;
        let empty = Stored(Nodes::new());
        let trie = ConformanceManifestTrieV1 {
            kind,
            source: &empty,
        };
        let inserts = BTreeMap::from([(key((1, 1)), [0; 32]), (key((1, 2)), [0; 32])]);
        let update = trie.apply(None, &inserts, &BTreeSet::new())?;
        // No older set: nothing of the newer one is read, though none of it can be.
        assert_eq!(trie.keeps(None, update.root), Ok(true));
        // A dropped set is not read either.
        assert_eq!(trie.keeps(update.root, None), Ok(false));
        assert!(trie.keeps(update.root, Some([9; 32])).is_err());
        assert!(trie.keeps(Some([9; 32]), update.root).is_err());
        // An older node below the root that cannot be read is an error too.
        let inserts = BTreeMap::from([(key((1, 1)), [0; 32]), (key((2, 1)), [0; 32])]);
        let other = trie.apply(None, &inserts, &BTreeSet::new())?;
        let mut nodes = other.nodes;
        nodes.extend(
            update
                .nodes
                .into_iter()
                .filter(|(digest, _)| Some(*digest) == update.root),
        );
        let stored = Stored(nodes);
        let partial = ConformanceManifestTrieV1 {
            kind,
            source: &stored,
        };
        assert!(partial.keeps(update.root, other.root).is_err());
        // So is a newer node below the root.
        assert!(partial.keeps(other.root, update.root).is_err());
        Ok(())
    }
}
