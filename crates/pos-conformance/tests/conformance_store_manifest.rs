//! The CSN1 store manifest trie through its public operations. Node bytes and digests that the
//! tests craft are built here independently with `blake3` and `ciborium`.

use ciborium::value::Value;
use pos_conformance::{
    ConformanceManifestDiffV1 as Diff, ConformanceManifestErrorV1 as Error,
    ConformanceManifestKindV1 as Kind, ConformanceManifestTrieV1 as Trie, ManifestNodeSourceV1,
    MAX_STORE_MANIFEST_NODE_BYTES_V1,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Leaves = BTreeMap<Vec<u8>, [u8; 32]>;
type Keys = BTreeSet<Vec<u8>>;

/// Nodes held in memory, by digest.
#[derive(Clone, Default)]
struct Store(BTreeMap<[u8; 32], Vec<u8>>);

impl ManifestNodeSourceV1 for Store {
    type Error = Infallible;

    fn node(&self, digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Infallible> {
        Ok(self
            .0
            .get(digest)
            .map(|bytes| Cow::Borrowed(bytes.as_slice())))
    }
}

/// A source whose every read fails.
struct Broken;

impl ManifestNodeSourceV1 for Broken {
    type Error = &'static str;

    fn node(&self, _digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, &'static str> {
        Err("disk")
    }
}

const fn trie(store: &Store) -> Trie<'_, Store> {
    Trie {
        kind: Kind::StoreManifest,
        source: store,
    }
}

const fn revocations(store: &Store) -> Trie<'_, Store> {
    Trie {
        kind: Kind::RevocationSet,
        source: store,
    }
}

/// A key of `length` bytes in `space`, filled with `fill`.
fn key(space: u8, length: usize, fill: u8) -> Vec<u8> {
    let mut key = vec![fill; length];
    key[0] = space;
    key
}

fn leaves(entries: &[(Vec<u8>, u8)]) -> Leaves {
    entries
        .iter()
        .map(|(key, value)| (key.clone(), [*value; 32]))
        .collect()
}

/// Remove from `store` every node below the root of a trie holding only `entries`, which are the
/// nodes of their subtree in any trie that holds them and no other key of their space.
fn forget_below(store: &mut Store, entries: &Leaves) -> TestResult {
    let mut alone = Store::default();
    let root = insert(&mut alone, None, entries)?.ok_or("root")?;
    alone.0.remove(&root);
    assert!(!alone.0.is_empty());
    for digest in alone.0.keys() {
        assert!(store.0.remove(digest).is_some());
    }
    Ok(())
}

/// Insert into `root`, keeping the new nodes in `store`.
fn insert(
    store: &mut Store,
    root: Option<[u8; 32]>,
    entries: &Leaves,
) -> TestResult<Option<[u8; 32]>> {
    let update = trie(store).apply(root, entries, &Keys::new())?;
    store.0.extend(update.nodes);
    Ok(update.root)
}

fn delete(
    store: &mut Store,
    root: Option<[u8; 32]>,
    keys: &[Vec<u8>],
) -> TestResult<Option<[u8; 32]>> {
    let deletes = keys.iter().cloned().collect();
    let update = trie(store).apply(root, &Leaves::new(), &deletes)?;
    store.0.extend(update.nodes);
    Ok(update.root)
}

fn cbor(value: &Value) -> TestResult<Vec<u8>> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes)?;
    Ok(bytes)
}

fn bytes(value: &[u8]) -> Value {
    Value::Bytes(value.to_vec())
}

fn entry(label: u64, child: Vec<Value>) -> Value {
    Value::Array(vec![label.into(), Value::Array(child)])
}

fn leaf(label: u8, key: &[u8], value: u8) -> Value {
    entry(
        label.into(),
        vec![1.into(), bytes(key), bytes(&[value; 32])],
    )
}

fn branch(label: u8, digest: [u8; 32]) -> Value {
    entry(label.into(), vec![0.into(), bytes(&digest)])
}

fn record_digest(fields: &[Value]) -> TestResult<[u8; 32]> {
    let mut message = b"PiglorOS.ConformanceStoreManifestNode.v1\0".to_vec();
    message.extend(cbor(&Value::Array(fields.to_vec()))?);
    Ok(*blake3::hash(&message).as_bytes())
}

/// Append the record digest to `fields`, keep the node in `store` and return its digest.
fn put(store: &mut Store, mut fields: Vec<Value>) -> TestResult<[u8; 32]> {
    let digest = record_digest(&fields)?;
    fields.push(bytes(&digest));
    store.0.insert(digest, cbor(&Value::Array(fields))?);
    Ok(digest)
}

fn fields(depth: u64, entries: Vec<Value>) -> Vec<Value> {
    vec!["CSN1".into(), 1.into(), depth.into(), Value::Array(entries)]
}

fn node(store: &mut Store, depth: u64, entries: Vec<Value>) -> TestResult<[u8; 32]> {
    put(store, fields(depth, entries))
}

/// Walk every node under `root`.
fn walk(trie: &Trie<'_, Store>, root: [u8; 32]) -> Result<Leaves, Error<Infallible>> {
    trie.enumerate(Some(root), &[])
}

#[test]
fn single_leaf_root_has_the_golden_bytes() -> TestResult {
    let mut one_key = key(1, 34, 0x11);
    one_key[1] = 0;
    let store = Store::default();
    let update = trie(&store).apply(None, &leaves(&[(one_key.clone(), 0x33)]), &Keys::new())?;

    let mut expected = Store::default();
    let root = node(&mut expected, 0, vec![leaf(1, &one_key, 0x33)])?;
    assert_eq!(update.root, Some(root));
    assert_eq!(update.nodes, expected.0);
    assert_eq!(
        blake3::Hash::from_bytes(root).to_hex().as_str(),
        "fab97376845577ac7556572c45e33b0aaf7eef3560d7867e2c3cf8c3d872d3df"
    );
    Ok(())
}

#[test]
fn keys_sharing_a_path_share_a_chain_of_nodes() -> TestResult {
    let mut first = key(1, 34, 0x11);
    let mut second = key(1, 34, 0x22);
    first[1] = 0;
    second[1] = 0;
    let store = Store::default();
    let entries = leaves(&[(first.clone(), 0x33), (second.clone(), 0x44)]);
    let update = trie(&store).apply(None, &entries, &Keys::new())?;

    let mut expected = Store::default();
    let pair = vec![leaf(0x11, &first, 0x33), leaf(0x22, &second, 0x44)];
    let below = node(&mut expected, 2, pair)?;
    let middle = node(&mut expected, 1, vec![branch(0, below)])?;
    let root = node(&mut expected, 0, vec![branch(1, middle)])?;
    assert_eq!(update.root, Some(root));
    assert_eq!(update.nodes, expected.0);
    assert_eq!(
        blake3::Hash::from_bytes(root).to_hex().as_str(),
        "259f46b513664c467fd1c353c7b942ad845bd2539d0b224f689391fc8fdc73ea"
    );
    Ok(())
}

#[test]
fn a_key_left_alone_becomes_a_leaf_again() -> TestResult {
    let first = key(3, 66, 7);
    let mut second = first.clone();
    second[65] = 8;
    let mut store = Store::default();
    let alone = insert(&mut store, None, &leaves(&[(first.clone(), 1)]))?;
    let update = trie(&store).apply(alone, &leaves(&[(second.clone(), 2)]), &Keys::new())?;
    // The root and one node for each of the 65 shared bytes.
    assert_eq!(update.nodes.len(), 66);
    store.0.extend(update.nodes);
    let both = update.root;
    assert_eq!(trie(&store).lookup(both, &first)?, Some([1; 32]));
    assert_eq!(trie(&store).lookup(both, &second)?, Some([2; 32]));

    let back = trie(&store).apply(both, &Leaves::new(), &Keys::from([second]))?;
    assert_eq!(back.root, alone);
    assert_eq!(back.nodes.len(), 1);
    assert_ne!(delete(&mut store, both, &[first])?, alone);
    Ok(())
}

#[test]
fn a_node_keeps_its_single_branch_after_a_deletion() -> TestResult {
    let first = key(1, 34, 5);
    let mut second = first.clone();
    second[33] = 6;
    let other = key(2, 34, 5);
    let mut store = Store::default();
    let pair = leaves(&[(first, 1), (second, 2)]);
    let without = insert(&mut store, None, &pair)?;
    let with = insert(&mut store, without, &leaves(&[(other.clone(), 3)]))?;
    assert_eq!(delete(&mut store, with, &[other])?, without);
    Ok(())
}

fn mixed_entries() -> Leaves {
    let mut entries = Leaves::new();
    for (space, length) in [(0, 34), (1, 34), (2, 34), (3, 66), (5, 65)] {
        for fill in [1, 2, 200] {
            entries.insert(key(space, length, fill), [fill; 32]);
        }
        let mut close = key(space, length, 1);
        close[length - 1] = 9;
        entries.insert(close, [space; 32]);
    }
    entries
}

#[test]
fn one_set_has_one_root_whatever_the_order() -> TestResult {
    let entries = mixed_entries();
    let mut store = Store::default();
    let batch = insert(&mut store, None, &entries)?;

    let mut forward = None;
    for (key, value) in &entries {
        let one = Leaves::from([(key.clone(), *value)]);
        forward = insert(&mut store, forward, &one)?;
    }
    let mut backward = None;
    for (key, value) in entries.iter().rev() {
        let one = Leaves::from([(key.clone(), *value)]);
        backward = insert(&mut store, backward, &one)?;
    }
    assert_eq!(forward, batch);
    assert_eq!(backward, batch);
    assert_eq!(walk(&trie(&store), batch.ok_or("root")?)?, entries);

    let extra = leaves(&[(key(0, 34, 77), 1), (key(5, 65, 3), 2)]);
    let grown = insert(&mut store, batch, &extra)?;
    let extra: Vec<_> = extra.into_keys().collect();
    assert_eq!(delete(&mut store, grown, &extra)?, batch);
    let all: Vec<_> = entries.into_keys().collect();
    assert_eq!(delete(&mut store, batch, &all)?, None);
    Ok(())
}

#[test]
fn changes_that_change_nothing_write_nothing() -> TestResult {
    let mut store = Store::default();
    let entries = mixed_entries();
    let root = insert(&mut store, None, &entries)?;
    // The last key ends where another leaf already sits.
    let mut beside = key(1, 34, 200);
    beside[33] = 0;
    let absent = Keys::from([key(1, 34, 99), key(0, 34, 250), beside]);

    for (inserts, deletes) in [
        (Leaves::new(), Keys::new()),
        (Leaves::new(), absent),
        (entries, Keys::new()),
    ] {
        let update = trie(&store).apply(root, &inserts, &deletes)?;
        assert_eq!(update.root, root);
        assert_eq!(update.nodes, BTreeMap::new());
    }
    let nothing = trie(&store).apply(None, &Leaves::new(), &Keys::from([key(1, 34, 1)]))?;
    assert_eq!(nothing.root, None);
    assert_eq!(nothing.nodes, BTreeMap::new());
    Ok(())
}

#[test]
fn an_insertion_replaces_a_value_and_wins_over_a_deletion() -> TestResult {
    let one = key(1, 34, 1);
    let mut store = Store::default();
    let root = insert(&mut store, None, &leaves(&[(one.clone(), 1)]))?;
    let update = trie(&store).apply(
        root,
        &leaves(&[(one.clone(), 2)]),
        &Keys::from([one.clone()]),
    )?;
    store.0.extend(update.nodes);
    assert_eq!(trie(&store).lookup(update.root, &one)?, Some([2; 32]));
    Ok(())
}

#[test]
fn lookup_finds_only_present_keys() -> TestResult {
    let mut store = Store::default();
    let entries = mixed_entries();
    let root = insert(&mut store, None, &entries)?;
    for (key, value) in &entries {
        assert_eq!(trie(&store).lookup(root, key)?, Some(*value));
        assert_eq!(trie(&store).lookup(None, key)?, None);
    }
    // Another leaf sits where this key would be, and here no entry sits at all.
    let mut beside = key(1, 34, 200);
    beside[33] = 0;
    assert_eq!(trie(&store).lookup(root, &beside)?, None);
    assert_eq!(trie(&store).lookup(root, &key(1, 34, 99))?, None);
    Ok(())
}

#[test]
fn keys_and_values_outside_the_trie_are_refused() {
    let store = Store::default();
    let manifest = trie(&store);
    let set = revocations(&store);
    let refused = [
        Vec::new(),
        key(4, 34, 0),
        key(6, 34, 0),
        key(0, 33, 0),
        key(1, 35, 0),
        key(2, 66, 0),
        key(3, 65, 0),
        key(3, 67, 0),
        key(5, 64, 0),
        key(5, 66, 0),
    ];
    for bad in refused {
        let keys = Keys::from([bad.clone()]);
        assert_eq!(manifest.lookup(None, &bad), Err(Error::EntryInvalid));
        assert_eq!(
            manifest.apply(None, &Leaves::new(), &keys),
            Err(Error::EntryInvalid)
        );
        assert_eq!(
            manifest.apply(None, &leaves(&[(bad, 0)]), &Keys::new()),
            Err(Error::EntryInvalid)
        );
    }
    assert_eq!(set.lookup(None, &key(1, 34, 0)), Err(Error::EntryInvalid));
    assert_eq!(set.lookup(None, &key(4, 34, 0)), Ok(None));
    assert_eq!(
        set.apply(None, &leaves(&[(key(4, 34, 0), 1)]), &Keys::new()),
        Err(Error::EntryInvalid)
    );
}

#[test]
fn a_revocation_set_holds_zero_values_under_space_four() -> TestResult {
    let mut store = Store::default();
    let entries = leaves(&[(key(4, 34, 1), 0), (key(4, 34, 2), 0)]);
    let update = revocations(&store).apply(None, &entries, &Keys::new())?;
    store.0.extend(update.nodes);
    assert_eq!(revocations(&store).enumerate(update.root, &[4])?, entries);
    Ok(())
}

#[test]
fn a_prefix_must_fit_a_key_of_the_trie() {
    let store = Store::default();
    let manifest = trie(&store);
    for bad in [key(4, 1, 0), key(1, 35, 0), key(3, 67, 0)] {
        assert_eq!(manifest.enumerate(None, &bad), Err(Error::EntryInvalid));
    }
    for good in [Vec::new(), key(1, 34, 0), key(3, 66, 0), key(5, 65, 0)] {
        assert_eq!(manifest.enumerate(None, &good), Ok(Leaves::new()));
    }
}

#[test]
fn enumeration_reads_only_the_prefix_subtree() -> TestResult {
    let mut wanted = Leaves::new();
    for report in [1, 2, 3] {
        let mut reference = key(3, 66, 9);
        reference[65] = report;
        wanted.insert(reference, [report; 32]);
    }
    let mut other_digest = key(3, 66, 9);
    other_digest[33] = 8;
    let elsewhere = leaves(&[(key(1, 34, 1), 1), (key(1, 34, 2), 2)]);
    let mut entries = wanted.clone();
    entries.insert(other_digest, [7; 32]);
    let mut store = Store::default();
    let root = insert(&mut store, None, &entries)?;
    let root = insert(&mut store, root, &elsewhere)?;

    // The space 1 subtree is not read, so it may be missing.
    let mut partial = store.clone();
    forget_below(&mut partial, &elsewhere)?;

    let prefix = &key(3, 66, 9)[..34];
    assert_eq!(trie(&partial).enumerate(root, prefix)?, wanted);
    let full = key(3, 66, 9);
    assert_eq!(trie(&partial).enumerate(root, &full)?, Leaves::new());
    let mut exact = full;
    exact[65] = 2;
    assert_eq!(
        trie(&partial).enumerate(root, &exact)?,
        leaves(&[(exact, 2)])
    );
    Ok(())
}

#[test]
fn diff_reports_added_removed_and_changed_keys() -> TestResult {
    let kept = key(1, 34, 1);
    let changed = key(1, 34, 2);
    let removed = key(2, 34, 3);
    let mut added = kept.clone();
    added[33] = 4;
    let mut store = Store::default();
    let entries = leaves(&[(kept, 1), (changed.clone(), 2), (removed.clone(), 3)]);
    let old = insert(&mut store, None, &entries)?;
    let inserts = leaves(&[(changed.clone(), 5), (added.clone(), 4)]);
    let update = trie(&store).apply(old, &inserts, &Keys::from([removed.clone()]))?;
    store.0.extend(update.nodes);
    let new = update.root;

    let expected = Diff {
        added: leaves(&[(added.clone(), 4)]),
        removed: leaves(&[(removed.clone(), 3)]),
        changed: BTreeMap::from([(changed.clone(), ([2; 32], [5; 32]))]),
    };
    assert_eq!(trie(&store).diff(old, new)?, expected);
    let reverse = Diff {
        added: leaves(&[(removed, 3)]),
        removed: leaves(&[(added, 4)]),
        changed: BTreeMap::from([(changed, ([5; 32], [2; 32]))]),
    };
    assert_eq!(trie(&store).diff(new, old)?, reverse);

    let all = Diff {
        added: entries.clone(),
        ..Diff::default()
    };
    assert_eq!(trie(&store).diff(None, old)?, all);
    let none = Diff {
        removed: entries,
        ..Diff::default()
    };
    assert_eq!(trie(&store).diff(old, None)?, none);
    Ok(())
}

#[test]
fn diff_skips_equal_subtrees() -> TestResult {
    let mut store = Store::default();
    let root = insert(&mut store, None, &mixed_entries())?;
    let empty = Store::default();
    assert_eq!(trie(&empty).diff(root, root)?, Diff::default());

    let one = key(1, 34, 99);
    let grown = insert(&mut store, root, &leaves(&[(one.clone(), 1)]))?;
    // Space 3 did not change, so the diff never reads below it.
    let space_three = trie(&store).enumerate(root, &[3])?;
    let mut partial = store.clone();
    forget_below(&mut partial, &space_three)?;

    let expected = Diff {
        added: leaves(&[(one, 1)]),
        ..Diff::default()
    };
    assert_eq!(trie(&partial).diff(root, grown)?, expected);
    Ok(())
}

#[test]
fn every_missing_node_and_every_failed_read_is_reported() -> TestResult {
    let mut store = Store::default();
    let entries = mixed_entries();
    let keys: Keys = entries.keys().cloned().collect();
    let root = insert(&mut store, None, &entries)?;
    let only = store.clone();
    let changed: Leaves = keys.iter().map(|key| (key.clone(), [250; 32])).collect();
    let other = insert(&mut store, root, &changed)?;

    for digest in only.0.keys() {
        let missing = Err(Error::NodeMismatch(*digest));
        let mut partial = store.clone();
        partial.0.remove(digest);
        let manifest = trie(&partial);
        assert_eq!(manifest.enumerate(root, &[]).map(|_| ()), missing);
        assert_eq!(
            manifest.apply(root, &Leaves::new(), &keys).map(|_| ()),
            missing
        );
        assert_eq!(manifest.diff(root, other).map(|_| ()), missing);
        assert_eq!(manifest.diff(other, root).map(|_| ()), missing);
        assert_eq!(manifest.diff(root, None).map(|_| ()), missing);
        assert_eq!(manifest.diff(None, root).map(|_| ()), missing);
        assert!(keys
            .iter()
            .any(|key| manifest.lookup(root, key).map(|_| ()) == missing));
    }

    let broken = Trie {
        kind: Kind::StoreManifest,
        source: &Broken,
    };
    let failed = Error::Source("disk");
    let one = key(1, 34, 1);
    assert_eq!(broken.lookup(root, &one), Err(failed.clone()));
    assert_eq!(broken.enumerate(root, &[]), Err(failed.clone()));
    assert_eq!(broken.diff(root, None), Err(failed.clone()));
    assert_eq!(
        broken.apply(root, &Leaves::new(), &Keys::new()),
        Err(failed)
    );
    Ok(())
}

#[test]
fn a_node_stored_under_another_digest_is_refused() -> TestResult {
    let one = key(1, 34, 1);
    let mut store = Store::default();
    let real = node(&mut store, 0, vec![leaf(1, &one, 1)])?;
    let wrong = [9; 32];
    let stored = store.0.get(&real).ok_or("node")?.clone();
    store.0.insert(wrong, stored);
    assert_eq!(walk(&trie(&store), wrong), Err(Error::NodeMismatch(wrong)));
    assert_eq!(walk(&trie(&store), real)?, leaves(&[(one, 1)]));

    // A root node under a child's name breaks the child's rules, and is still reported as
    // another node.
    let child = [8; 32];
    let stored = store.0.get(&real).ok_or("node")?.clone();
    store.0.insert(child, stored);
    let root = node(&mut store, 0, vec![branch(1, child)])?;
    assert_eq!(walk(&trie(&store), root), Err(Error::NodeMismatch(child)));
    Ok(())
}

/// A source that answers every name with the same node.
struct Echo(Vec<u8>);

impl ManifestNodeSourceV1 for Echo {
    type Error = Infallible;

    fn node(&self, _digest: &[u8; 32]) -> Result<Option<Cow<'_, [u8]>>, Infallible> {
        Ok(Some(Cow::Borrowed(&self.0)))
    }
}

#[test]
fn a_source_that_loops_back_is_refused() -> TestResult {
    let mut store = Store::default();
    let root = node(&mut store, 0, vec![branch(1, [7; 32])])?;
    let echo = Echo(store.0.get(&root).ok_or("node")?.clone());
    let looping = Trie {
        kind: Kind::StoreManifest,
        source: &echo,
    };
    let refused = Err(Error::NodeMismatch([7; 32]));
    assert_eq!(looping.enumerate(Some(root), &[]), refused);
    assert_eq!(
        looping.lookup(Some(root), &key(1, 34, 1)),
        Err(Error::NodeMismatch([7; 32]))
    );
    Ok(())
}

/// Refused as invalid both under the node's own name and under another one.
fn assert_invalid_under_any_name(own: [u8; 32], raw: &[u8]) {
    for name in [own, [8; 32]] {
        let store = Store(BTreeMap::from([(name, raw.to_vec())]));
        assert_eq!(walk(&trie(&store), name), Err(Error::NodeInvalid));
    }
}

/// The record of `fields` with its record digest appended, and that digest.
fn sealed(fields: Vec<Value>) -> TestResult<([u8; 32], Vec<u8>)> {
    let mut store = Store::default();
    let digest = put(&mut store, fields)?;
    Ok((digest, store.0.remove(&digest).ok_or("node")?))
}

#[test]
fn records_around_the_size_bound_are_invalid() -> TestResult {
    for length in [
        MAX_STORE_MANIFEST_NODE_BYTES_V1,
        MAX_STORE_MANIFEST_NODE_BYTES_V1 + 1,
    ] {
        // A leaf key pads the record to exactly `length` bytes.
        let entries = vec![leaf(1, &vec![1; length - 84], 1)];
        let (digest, record) = sealed(fields(0, entries))?;
        assert_eq!(record.len(), length);
        assert_invalid_under_any_name(digest, &record);
    }
    Ok(())
}

#[test]
fn records_breaking_a_rule_are_invalid_under_any_name() -> TestResult {
    let one = key(1, 34, 1);
    let two = key(2, 34, 2);
    let good = fields(0, vec![leaf(1, &one, 1)]);
    let with = |index: usize, value: Value| {
        let mut changed = good.clone();
        changed[index] = value;
        changed
    };
    let value = bytes(&[1; 32]);
    let child = |parts: Vec<Value>| fields(0, vec![entry(1, parts)]);
    let negative: Value = (-1).into();
    let mut spare_item = good.clone();
    spare_item.push(0.into());
    for bad in [
        with(0, "CSN2".into()),
        with(1, 2.into()),
        with(2, "0".into()),
        with(2, negative),
        with(2, u64::MAX.into()),
        with(3, 0.into()),
        with(3, Value::Array(Vec::new())),
        with(3, Value::Array(vec![0.into()])),
        fields(0, vec![leaf(2, &two, 1), leaf(1, &one, 1)]),
        fields(0, vec![leaf(1, &one, 1), leaf(1, &one, 1)]),
        fields(0, vec![leaf(2, &one, 1)]),
        fields(0, vec![leaf(1, &key(1, 33, 1), 1)]),
        fields(0, vec![leaf(4, &key(4, 34, 4), 1)]),
        fields(0, vec![branch(4, [1; 32])]),
        fields(1, vec![leaf(1, &one, 1)]),
        fields(65, vec![branch(0, [1; 32])]),
        // Leaves of two spaces share no path below the root.
        fields(1, vec![leaf(1, &one, 1), leaf(2, &two, 1)]),
        // No space 1 key is long enough for a branch beside this leaf.
        fields(33, vec![leaf(1, &one, 1), branch(2, [1; 32])]),
        fields(
            0,
            vec![entry(1, vec![0.into(), value.clone(), 0.into(), 0.into()])],
        ),
        fields(
            0,
            vec![Value::Array(vec![
                1.into(),
                Value::Array(vec![0.into(), value.clone()]),
                0.into(),
            ])],
        ),
        child(vec![2.into(), value.clone()]),
        child(vec![0.into(), bytes(&one), value.clone()]),
        child(vec![0.into(), bytes(&one), value.clone(), 0.into()]),
        child(vec![1.into(), bytes(&one), value.clone(), value]),
        spare_item,
    ] {
        let (digest, record) = sealed(bad)?;
        assert_invalid_under_any_name(digest, &record);
    }
    Ok(())
}

#[test]
fn a_branch_is_bounded_by_the_longest_key_of_the_trie() -> TestResult {
    let name = [8; 32];
    for (kind, depth, expected) in [
        (Kind::StoreManifest, 64, Error::NodeMismatch(name)),
        (Kind::RevocationSet, 32, Error::NodeMismatch(name)),
        (Kind::RevocationSet, 33, Error::NodeInvalid),
    ] {
        let (_, record) = sealed(fields(depth, vec![branch(0, [1; 32])]))?;
        let store = Store(BTreeMap::from([(name, record)]));
        let trie = Trie {
            kind,
            source: &store,
        };
        assert_eq!(walk(&trie, name), Err(expected));
    }
    Ok(())
}

#[test]
fn a_node_reached_by_another_path_is_refused() -> TestResult {
    let mut first = key(1, 34, 1);
    first[1] = 0;
    let mut second = key(1, 34, 2);
    second[1] = 0;
    let mut store = Store::default();
    let pair = vec![leaf(1, &first, 1), leaf(2, &second, 1)];
    let below = node(&mut store, 2, pair)?;
    let root = node(&mut store, 0, vec![branch(1, below)])?;
    assert_eq!(walk(&trie(&store), root), Err(Error::NodeInvalid));

    // The depth is right, but the leaves start with another second byte.
    let middle = node(&mut store, 1, vec![branch(3, below)])?;
    let root = node(&mut store, 0, vec![branch(1, middle)])?;
    assert_eq!(walk(&trie(&store), root), Err(Error::NodeInvalid));
    Ok(())
}

#[test]
fn bytes_outside_the_canonical_form_are_invalid_under_any_name() -> TestResult {
    let one = key(1, 34, 1);
    let (digest, good) = sealed(fields(0, vec![leaf(1, &one, 1)]))?;
    // The array head, the magic text head and its four bytes, then the one-byte version.
    assert_eq!(good[..7], [0x85, 0x64, b'C', b'S', b'N', b'1', 0x01]);
    let version = |item: &[u8]| [&good[..6], item, &good[7..]].concat();

    let mut indefinite = good.clone();
    indefinite[0] = 0x9f;
    indefinite.push(0xff);
    let mut not_utf8 = good.clone();
    not_utf8[2] = 0xff;
    let mut altered_content = good.clone();
    altered_content[good.len() - 35] ^= 1;
    let mut altered_digest = good.clone();
    altered_digest[good.len() - 1] ^= 1;
    let long_array_head = [&[0x98, 0x05][..], &good[1..]].concat();
    // The record digest is the last item: a two-byte head and 32 bytes.
    let (body, digest_item) = good.split_at(good.len() - 34);
    assert_eq!(digest_item[..2], [0x58, 0x20]);
    let long_bytes_head = [body, &[0x59, 0x00, 0x20], &digest_item[2..]].concat();
    let mut nesting = vec![0x81; 60_000];
    nesting.push(0);

    for raw in [
        version(&[0x18, 0x01]),
        version(&[0xf9, 0x3c, 0x00]),
        version(&[0xc0, 0x01]),
        version(&[0xa0]),
        indefinite,
        not_utf8,
        altered_content,
        altered_digest,
        long_array_head,
        long_bytes_head,
        nesting,
    ] {
        assert_invalid_under_any_name(digest, &raw);
    }
    Ok(())
}

#[test]
fn malformed_node_bytes_are_refused() -> TestResult {
    let one = key(1, 34, 1);
    let good = fields(0, vec![leaf(1, &one, 1)]);

    let mut crafted = Store::default();
    let mut roots = Vec::new();
    let with = |index: usize, value: Value| {
        let mut changed = good.clone();
        changed[index] = value;
        changed
    };
    let with_entry = |entry: Value| fields(0, vec![entry]);
    let child = |parts: Vec<Value>| with_entry(entry(1, parts));
    let value = bytes(&[1; 32]);
    for bad in [
        with(0, "CSN2".into()),
        with(0, 7.into()),
        with(1, 2.into()),
        with(2, 1.into()),
        with(3, 0.into()),
        with(3, Value::Array(Vec::new())),
        with_entry(0.into()),
        with_entry(Value::Array(vec![1.into()])),
        with_entry(Value::Array(vec![1.into(), 0.into()])),
        with_entry(entry(256, vec![1.into(), bytes(&one), value.clone()])),
        with_entry(Value::Array(vec!["1".into(), Value::Array(Vec::new())])),
        child(Vec::new()),
        child(vec![0.into()]),
        child(vec![0.into(), 0.into()]),
        child(vec![0.into(), bytes(&[1; 31])]),
        child(vec![2.into(), bytes(&[1; 32])]),
        child(vec![0.into(), bytes(&one), value.clone()]),
        child(vec![1.into(), 0.into(), value.clone()]),
        child(vec![1.into(), bytes(&one), 0.into()]),
        child(vec![1.into(), bytes(&one), value.clone(), value]),
        vec!["CSN1".into(), 1.into()],
    ] {
        roots.push(put(&mut crafted, bad)?);
    }

    let digest = record_digest(&good)?;
    let mut sealed = good.clone();
    sealed.push(bytes(&digest));
    let encoded = cbor(&Value::Array(sealed))?;
    let mut trailing = encoded.clone();
    trailing.push(0);
    for (index, raw) in [
        trailing,
        encoded[..encoded.len() - 1].to_vec(),
        cbor(&Value::Array(good.clone()))?,
        cbor(&0.into())?,
        cbor(&Value::Null)?,
        vec![0; MAX_STORE_MANIFEST_NODE_BYTES_V1 + 1],
    ]
    .into_iter()
    .enumerate()
    {
        let name = [u8::try_from(index)?; 32];
        crafted.0.insert(name, raw);
        roots.push(name);
    }

    for root in roots {
        assert_eq!(walk(&trie(&crafted), root), Err(Error::NodeInvalid));
    }
    let mut wrong_record_digest = encoded.clone();
    *wrong_record_digest.last_mut().ok_or("empty")? ^= 1;
    crafted.0.insert(digest, wrong_record_digest);
    assert_eq!(walk(&trie(&crafted), digest), Err(Error::NodeInvalid));
    crafted.0.insert(digest, encoded);
    assert_eq!(walk(&trie(&crafted), digest)?, leaves(&[(one, 1)]));
    Ok(())
}

#[test]
fn root_entries_follow_the_node_rules() -> TestResult {
    let one = key(1, 34, 1);
    let two = key(2, 34, 2);
    let short = key(1, 33, 1);
    let unknown = key(4, 34, 4);
    let long = key(1, 35, 1);
    let mut store = Store::default();
    for entries in [
        vec![leaf(2, &two, 1), leaf(1, &one, 1)],
        vec![leaf(1, &one, 1), leaf(1, &one, 1)],
        vec![leaf(2, &one, 1)],
        vec![leaf(1, &short, 1)],
        vec![leaf(1, &long, 1)],
        vec![leaf(4, &unknown, 0)],
        vec![branch(4, [1; 32])],
    ] {
        let root = node(&mut store, 0, entries)?;
        assert_eq!(walk(&trie(&store), root), Err(Error::NodeInvalid));
    }
    for (entries, expected) in [
        (vec![leaf(1, &one, 1)], Err(Error::NodeInvalid)),
        (vec![leaf(4, &unknown, 1)], Err(Error::NodeInvalid)),
        (
            vec![leaf(4, &unknown, 0)],
            Ok(leaves(&[(unknown.clone(), 0)])),
        ),
    ] {
        let root = node(&mut store, 0, entries)?;
        assert_eq!(walk(&revocations(&store), root), expected);
    }

    let mut last_byte_set = [0; 32];
    last_byte_set[31] = 1;
    let parts = vec![1.into(), bytes(&unknown), bytes(&last_byte_set)];
    let root = node(&mut store, 0, vec![entry(4, parts)])?;
    assert_eq!(walk(&revocations(&store), root), Err(Error::NodeInvalid));
    let inserts = Leaves::from([(unknown, last_byte_set)]);
    assert_eq!(
        revocations(&store).apply(None, &inserts, &Keys::new()),
        Err(Error::EntryInvalid)
    );
    Ok(())
}

#[test]
fn a_leaf_key_extends_every_byte_of_a_deeper_path() -> TestResult {
    let mut first = key(1, 34, 1);
    first[1] = 0;
    let mut second = key(1, 34, 2);
    second[1] = 0;
    let mut stray = second.clone();
    stray[1] = 5;
    let mut store = Store::default();
    for (other, expected) in [
        (
            &second,
            Ok(leaves(&[(first.clone(), 1), (second.clone(), 1)])),
        ),
        (&stray, Err(Error::NodeInvalid)),
    ] {
        let pair = vec![leaf(1, &first, 1), leaf(2, other, 1)];
        let below = node(&mut store, 2, pair)?;
        let middle = node(&mut store, 1, vec![branch(0, below)])?;
        let root = node(&mut store, 0, vec![branch(1, middle)])?;
        assert_eq!(walk(&trie(&store), root), expected);
    }
    Ok(())
}

#[test]
fn enumeration_skips_a_subtree_that_parts_deep_in_the_key() -> TestResult {
    let pair = |byte: u8| {
        let mut first = key(3, 66, 9);
        first[33] = byte;
        let mut second = first.clone();
        second[65] = 1;
        leaves(&[(first, 1), (second, 2)])
    };
    let wanted = pair(7);
    let other = pair(8);
    let mut entries = wanted.clone();
    entries.extend(other.clone());
    let mut store = Store::default();
    let root = insert(&mut store, None, &entries)?;

    // Below byte 33 the other pair has the same nodes on its own as in the whole trie.
    let mut alone = Store::default();
    insert(&mut alone, None, &other)?;
    let held = store.0.len();
    store.0.retain(|digest, _| !alone.0.contains_key(digest));
    assert_eq!(held - store.0.len(), 32);

    let mut prefix = key(3, 66, 9)[..40].to_vec();
    prefix[33] = 7;
    assert_eq!(trie(&store).enumerate(root, &prefix)?, wanted);
    Ok(())
}

#[test]
fn a_leaf_key_extends_the_node_path() -> TestResult {
    let one = key(1, 34, 1);
    let two = key(1, 34, 2);
    let mut stray = two.clone();
    stray[0] = 2;
    let mut store = Store::default();
    for (second, expected) in [
        (&two, Ok(leaves(&[(one.clone(), 1), (two.clone(), 1)]))),
        (&stray, Err(Error::NodeInvalid)),
    ] {
        let below = node(&mut store, 1, vec![leaf(1, &one, 1), leaf(2, second, 1)])?;
        let root = node(&mut store, 0, vec![branch(1, below)])?;
        assert_eq!(walk(&trie(&store), root), expected);
    }
    Ok(())
}

#[test]
fn only_the_root_may_hold_a_lone_leaf() -> TestResult {
    let one = key(1, 34, 1);
    let mut store = Store::default();
    let below = node(&mut store, 1, vec![leaf(1, &one, 1)])?;
    let root = node(&mut store, 0, vec![branch(1, below)])?;
    assert_eq!(walk(&trie(&store), root), Err(Error::NodeInvalid));
    Ok(())
}

/// A chain of single branches from the root down to `bottom`, along `path`.
fn chain(store: &mut Store, path: &[u8], bottom: [u8; 32]) -> TestResult<[u8; 32]> {
    let mut digest = bottom;
    for (depth, &label) in path.iter().enumerate().rev() {
        digest = node(store, depth as u64, vec![branch(label, digest)])?;
    }
    Ok(digest)
}

#[test]
fn no_node_sits_below_the_last_key_byte() -> TestResult {
    let first = key(1, 34, 0);
    let mut second = first.clone();
    second[33] = 1;
    let mut store = Store::default();
    let pair = vec![leaf(0, &first, 1), leaf(1, &second, 1)];
    let last = node(&mut store, 33, pair)?;
    let root = chain(&mut store, &first[..33], last)?;
    assert_eq!(
        walk(&trie(&store), root)?,
        leaves(&[(first.clone(), 1), (second, 1)])
    );

    let deeper = node(&mut store, 33, vec![branch(0, [7; 32])])?;
    let root = chain(&mut store, &first[..33], deeper)?;
    assert_eq!(walk(&trie(&store), root), Err(Error::NodeInvalid));
    Ok(())
}

#[test]
fn a_full_node_stays_within_the_bound() -> TestResult {
    let mut entries = Leaves::new();
    for code in 0..=255 {
        let mut reference = key(3, 66, 1);
        reference[1] = code;
        entries.insert(reference, [code; 32]);
    }
    let store = Store::default();
    let update = trie(&store).apply(None, &entries, &Keys::new())?;
    let largest = update.nodes.values().map(Vec::len).max().ok_or("node")?;
    assert!(largest > 26_000);
    assert!(largest <= MAX_STORE_MANIFEST_NODE_BYTES_V1);
    assert_eq!(MAX_STORE_MANIFEST_NODE_BYTES_V1, 65_536);
    let full = Store(update.nodes);
    assert_eq!(walk(&trie(&full), update.root.ok_or("root")?)?, entries);
    Ok(())
}

#[test]
fn ten_thousand_keys_match_an_ordered_map() -> TestResult {
    let generated = |number: u32| {
        let hash = *blake3::hash(&number.to_be_bytes()).as_bytes();
        let mut key = vec![hash[0] % 3, 0];
        key.extend_from_slice(&hash);
        (key, hash)
    };
    let mut expected: Leaves = (0..10_000).map(generated).collect();
    let mut store = Store::default();
    let first = insert(&mut store, None, &expected)?;

    let deletes: Keys = expected.keys().step_by(3).cloned().collect();
    let inserts: Leaves = (10_000..11_000).map(generated).collect();
    let update = trie(&store).apply(first, &inserts, &deletes)?;
    store.0.extend(update.nodes);
    let mut model = expected.clone();
    model.retain(|key, _| !deletes.contains(key));
    model.extend(inserts.clone());

    assert_eq!(walk(&trie(&store), update.root.ok_or("root")?)?, model);
    let diff = trie(&store).diff(first, update.root)?;
    expected.retain(|key, _| deletes.contains(key));
    assert_eq!(diff.removed, expected);
    assert_eq!(diff.added, inserts);
    assert_eq!(diff.changed, BTreeMap::new());

    let rebuilt = insert(&mut Store::default(), None, &model)?;
    assert_eq!(rebuilt, update.root);
    Ok(())
}

#[test]
fn errors_describe_themselves() {
    type E = Error<&'static str>;
    assert_eq!(
        E::Source("disk").to_string(),
        "the manifest node source failed: disk"
    );
    assert_eq!(
        E::NodeMismatch([0; 32]).to_string(),
        "a named manifest node is absent or differs"
    );
    assert_eq!(E::NodeInvalid.to_string(), "invalid manifest node");
    assert_eq!(E::EntryInvalid.to_string(), "invalid manifest key or value");
}
