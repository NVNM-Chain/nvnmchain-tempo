//! The contract's tree and what its leaves say, in RocksDB.
//!
//! `leaf` holds the leaves in the contract's order and `node` every node over them, so both only
//! grow; `block` tells a block the chain replaced, and the rest find a leaf by what it anchors.
//! Nothing here is hidden from a read: one that wants an earlier state leaves out the leaves past
//! that state's count.

use std::{
    path::Path,
    sync::{Arc, OnceLock},
    thread::sleep,
    time::{Duration, Instant},
};

use alloy_eips::BlockNumHash;
use alloy_primitives::{Address, B256, keccak256};
use parking_lot::RwLock;
use rocksdb::{DB, Direction, IteratorMode, Options, WriteBatch};

use super::{
    leaf::{Content, Leaf},
    mmr::{hash_leaf, hash_merge, heights},
};
use crate::store::{cf, open_db};

/// Bump when a key or value changes shape; an index stamped otherwise is rebuilt.
const LAYOUT: &str = "anchoring-record-index/3";

const CF_META: &str = "meta";
/// Leaf index: the [`Leaf`].
const CF_LEAF: &str = "leaf";
/// Height, then the place among the nodes that high: the hash.
const CF_NODE: &str = "node";
/// Registry, record: the leaf's index.
const CF_RECORD: &str = "record";
/// Checksum's hash, registry, record: nothing.
const CF_SUM: &str = "sum";
/// Registry, number of the status change: the leaf's index.
const CF_CHANGE: &str = "change";
/// Registry, record, version, leaf index of a status change: nothing.
const CF_STATUS: &str = "status";
/// Block that holds leaves: its hash.
const CF_BLOCK: &str = "block";
const CFS: [&str; 8] = [
    CF_META, CF_LEAF, CF_NODE, CF_RECORD, CF_SUM, CF_CHANGE, CF_STATUS, CF_BLOCK,
];

const KEY_LAYOUT: &[u8] = b"layout";
/// The tip's hash, then its number.
const KEY_TIP: &[u8] = b"tip";

/// The longest [`Reader::reach`] waits, where the index is milliseconds behind the head.
const PATIENCE: Duration = Duration::from_secs(1);

/// Further behind than this many blocks, more than it may index within [`PATIENCE`], the index is
/// catching up, which no request waits for.
const NEAR: u64 = 64;

/// The most records under one checksum a request reads. A checksum may be anchored any number of
/// times, so a request without a bound would cost as long a scan as anyone cares to set up.
pub(super) const MOST_WITH: usize = 10_000;

/// The writing half, owned by the ExEx alone.
#[derive(Debug)]
pub struct Store {
    db: Arc<DB>,
    kept: Arc<RwLock<()>>,
    stopped: Arc<OnceLock<String>>,
}

/// The read half, shared by every request.
#[derive(Clone, Debug)]
pub struct Reader {
    db: Arc<DB>,
    /// Held for reading, it keeps the leaves there are: [`Store::truncate`] waits for it, and
    /// what [`Store::append`] adds moves none of them.
    pub(super) kept: Arc<RwLock<()>>,
    /// Why the index stopped, once it has: it reads no block past its tip from then on.
    pub(super) stopped: Arc<OnceLock<String>>,
}

fn key<const N: usize>(parts: [u64; N]) -> Vec<u8> {
    parts.map(u64::to_be_bytes).concat()
}

fn sum_key(checksum: &str, rest: &[u64]) -> Vec<u8> {
    let rest = rest.iter().flat_map(|part| part.to_be_bytes());
    keccak256(checksum).into_iter().chain(rest).collect()
}

fn tip_row(block: BlockNumHash) -> Vec<u8> {
    [&block.hash[..], &block.number.to_be_bytes()[..]].concat()
}

/// The last 8 bytes of a key or value, which every one ends in.
fn last_u64(bytes: &[u8]) -> eyre::Result<u64> {
    let last = bytes.last_chunk();
    let last = last.ok_or_else(|| eyre::eyre!("a row of {} bytes", bytes.len()))?;
    Ok(u64::from_be_bytes(*last))
}

impl Store {
    /// Open the index at `path` of `contract` on `chain_id`, starting over if it was written
    /// by another layout or for another chain: the receipts hand all of it back.
    pub(super) fn open(path: &Path, chain_id: u64, contract: Address) -> eyre::Result<Self> {
        let layout = format!("{LAYOUT}, contract {contract} on chain {chain_id}");
        let mut db = open_db(path, &CFS)?;
        let held = db.get_cf(cf(&db, CF_META), KEY_LAYOUT)?;
        if held.is_some_and(|held| held != layout.as_bytes()) {
            drop(db);
            DB::destroy(&Options::default(), path)?;
            db = open_db(path, &CFS)?;
        }
        db.put_cf(cf(&db, CF_META), KEY_LAYOUT, layout)?;
        Ok(Self {
            db: Arc::new(db),
            kept: Arc::default(),
            stopped: Arc::default(),
        })
    }

    pub(super) fn reader(&self) -> Reader {
        Reader {
            db: self.db.clone(),
            kept: self.kept.clone(),
            stopped: self.stopped.clone(),
        }
    }

    /// Add `leaves`, all there are in `block`, and move the tip to it, in one write.
    pub(super) fn append(&mut self, block: BlockNumHash, leaves: Vec<Leaf>) -> eyre::Result<()> {
        let reader = self.reader();
        let mut batch = WriteBatch::default();
        batch.put_cf(cf(&self.db, CF_META), KEY_TIP, tip_row(block));
        if !leaves.is_empty() {
            batch.put_cf(cf(&self.db, CF_BLOCK), key([block.number]), block.hash);
        }

        let leaf_count = reader.leaf_count()?;
        // The live peaks and their heights, the lowest last.
        let mut peaks: Vec<_> = heights(leaf_count).zip(reader.peaks(leaf_count)?).collect();
        for (index, leaf) in (leaf_count..).zip(leaves) {
            let (registry_id, record_id) = (leaf.registry_id, leaf.record_id);
            match &leaf.content {
                Content::Record { checksum, .. } => {
                    let at = key([registry_id, record_id]);
                    batch.put_cf(cf(&self.db, CF_RECORD), at, key([index]));
                    let at = sum_key(checksum, &[registry_id, record_id]);
                    batch.put_cf(cf(&self.db, CF_SUM), at, b"");
                }
                Content::Status {
                    change,
                    index: version,
                    ..
                } => {
                    let at = key([registry_id, *change]);
                    batch.put_cf(cf(&self.db, CF_CHANGE), at, key([index]));
                    let at = key([registry_id, record_id, *version, index]);
                    batch.put_cf(cf(&self.db, CF_STATUS), at, b"");
                }
            }
            let row = serde_json::to_vec(&leaf)?;
            batch.put_cf(cf(&self.db, CF_LEAF), key([index]), row);

            let (mut height, mut node) = (0, hash_leaf(leaf.commitment()));
            loop {
                let at = key([height.into(), index >> height]);
                batch.put_cf(cf(&self.db, CF_NODE), at, node);
                let Some((_, left)) = peaks.pop_if(|(peak, _)| *peak == height) else {
                    break;
                };
                node = hash_merge(left, node);
                height += 1;
            }
            peaks.push((height, node));
        }
        Ok(self.db.write(batch)?)
    }

    /// Take back every leaf past `block` and the tip to it; every leaf and the tip without one.
    pub(super) fn truncate(&mut self, block: Option<BlockNumHash>) -> eyre::Result<()> {
        let _kept = self.kept.write();
        let reader = self.reader();
        let mut batch = WriteBatch::default();
        match block {
            Some(block) => batch.put_cf(cf(&self.db, CF_META), KEY_TIP, tip_row(block)),
            None => batch.delete_cf(cf(&self.db, CF_META), KEY_TIP),
        }
        for index in (0..reader.leaf_count()?).rev() {
            let leaf = reader.leaf(index)?;
            if block.is_some_and(|block| leaf.block_number <= block.number) {
                break;
            }
            batch.delete_cf(cf(&self.db, CF_BLOCK), key([leaf.block_number]));
            let (registry_id, record_id) = (leaf.registry_id, leaf.record_id);
            match leaf.content {
                Content::Record { checksum, .. } => {
                    batch.delete_cf(cf(&self.db, CF_RECORD), key([registry_id, record_id]));
                    let at = sum_key(&checksum, &[registry_id, record_id]);
                    batch.delete_cf(cf(&self.db, CF_SUM), at);
                }
                Content::Status {
                    change,
                    index: version,
                    ..
                } => {
                    batch.delete_cf(cf(&self.db, CF_CHANGE), key([registry_id, change]));
                    let at = key([registry_id, record_id, version, index]);
                    batch.delete_cf(cf(&self.db, CF_STATUS), at);
                }
            }
            batch.delete_cf(cf(&self.db, CF_LEAF), key([index]));
            // The leaf, and the nodes it completed.
            for height in 0..=index.trailing_ones() {
                let at = key([height.into(), index >> height]);
                batch.delete_cf(cf(&self.db, CF_NODE), at);
            }
        }
        Ok(self.db.write(batch)?)
    }
}

impl Reader {
    /// The block the index holds every leaf up to; none before the first.
    pub(super) fn tip(&self) -> eyre::Result<Option<BlockNumHash>> {
        let Some(row) = self.db.get_cf(cf(&self.db, CF_META), KEY_TIP)? else {
            return Ok(None);
        };
        let number = last_u64(&row)?;
        let hash = B256::try_from(&row[..row.len() - 8])?;
        Ok(Some(BlockNumHash::new(number, hash)))
    }

    /// The blocks that hold leaves, the newest first.
    pub(super) fn leaf_blocks(&self) -> impl Iterator<Item = eyre::Result<BlockNumHash>> {
        let rows = self
            .db
            .iterator_cf(cf(&self.db, CF_BLOCK), IteratorMode::End);
        rows.map(|row| {
            let (number, hash) = row?;
            Ok(BlockNumHash::new(
                last_u64(&number)?,
                B256::try_from(&hash[..])?,
            ))
        })
    }

    /// Wait for the index to hold `block`, one the node has, unless it is far from it.
    pub(super) fn reach(&self, block: u64) -> eyre::Result<()> {
        let started = Instant::now();
        while started.elapsed() < PATIENCE {
            match self.tip()? {
                Some(tip) if tip.number < block && block - tip.number <= NEAR => {
                    sleep(Duration::from_millis(1));
                }
                _ => break,
            }
        }
        Ok(())
    }

    pub(super) fn leaf_count(&self) -> eyre::Result<u64> {
        let last = self
            .db
            .iterator_cf(cf(&self.db, CF_LEAF), IteratorMode::End)
            .next()
            .transpose()?;
        last.map_or(Ok(0), |(index, _)| Ok(last_u64(&index)? + 1))
    }

    /// Leaf `index`, one there is.
    pub(super) fn leaf(&self, index: u64) -> eyre::Result<Leaf> {
        let row = self.db.get_cf(cf(&self.db, CF_LEAF), key([index]))?;
        let row = row.ok_or_else(|| eyre::eyre!("no leaf {index} in the index"))?;
        Ok(serde_json::from_slice(&row)?)
    }

    /// The node `height` above the leaves that is `place`th from the first, one there is.
    pub(super) fn node(&self, height: u32, place: u64) -> eyre::Result<B256> {
        let row = self
            .db
            .get_cf(cf(&self.db, CF_NODE), key([height.into(), place]))?;
        let row = row.ok_or_else(|| eyre::eyre!("no node {place} at height {height}"))?;
        Ok(B256::try_from(row.as_slice())?)
    }

    /// The peaks over the first `leaf_count` leaves, ones there are, the highest first.
    pub(super) fn peaks(&self, leaf_count: u64) -> eyre::Result<Vec<B256>> {
        heights(leaf_count)
            .map(|height| self.node(height, (leaf_count >> height) - 1))
            .collect()
    }

    /// The leaf that anchors a record.
    pub(super) fn record(&self, registry_id: u64, record_id: u64) -> eyre::Result<Option<u64>> {
        self.index_at(CF_RECORD, &key([registry_id, record_id]))
    }

    /// The leaf of a registry's status change number `change`.
    pub(super) fn change(&self, registry_id: u64, change: u64) -> eyre::Result<Option<u64>> {
        self.index_at(CF_CHANGE, &key([registry_id, change]))
    }

    /// The last status change of a version among the first `leaf_count` leaves.
    pub(super) fn last_status(
        &self,
        registry_id: u64,
        record_id: u64,
        version: u64,
        leaf_count: u64,
    ) -> eyre::Result<Option<u64>> {
        self.last_below(
            CF_STATUS,
            key([registry_id, record_id, version]),
            leaf_count,
        )
    }

    /// The newest record of a registry that anchors `checksum`, of those with an id up to `last`.
    pub(super) fn newest_with(
        &self,
        checksum: &str,
        registry_id: u64,
        last: u64,
    ) -> eyre::Result<Option<u64>> {
        let bound = last.saturating_add(1);
        self.last_below(CF_SUM, sum_key(checksum, &[registry_id]), bound)
    }

    /// The registry and id of each record that anchors `checksum`, in order; of `registry_id`'s
    /// alone if it names one, and of any registry only up to the record `last_of` gives for it.
    /// The first [`MOST_WITH`] of them, or the last if `newest`. An error once it has passed
    /// more registries than that whose other records are later ones: what it found would not
    /// be all there was.
    pub(super) fn records_with(
        &self,
        checksum: &str,
        registry_id: Option<u64>,
        newest: bool,
        mut last_of: impl FnMut(u64) -> eyre::Result<u64>,
    ) -> eyre::Result<Vec<(u64, u64)>> {
        let prefix = sum_key(checksum, registry_id.as_slice());
        // Past every key of the prefix, which a registry and a record id end at most.
        let end = [&prefix[..], &[u8::MAX; 16]].concat();
        let (from, direction) = if newest {
            (&end, Direction::Reverse)
        } else {
            (&prefix, Direction::Forward)
        };
        let mode = IteratorMode::From(from, direction);
        let mut rows = self.db.iterator_cf(cf(&self.db, CF_SUM), mode);
        let mut found = Vec::new();
        // The registry the rows are at and its last record.
        let mut at = None;
        let mut passed = 0;
        while found.len() < MOST_WITH {
            let row = rows.next().transpose()?;
            let Some((key, _)) = row.filter(|(key, _)| key.starts_with(&prefix)) else {
                break;
            };
            let (registry, record_id) = key.split_at(key.len() - 8);
            let (registry, record_id) = (last_u64(registry)?, last_u64(record_id)?);
            let last = match at {
                Some((held, last)) if held == registry => last,
                _ => last_of(registry)?,
            };
            at = Some((registry, last));
            if record_id <= last {
                found.push((registry, record_id));
                continue;
            }
            passed += 1;
            eyre::ensure!(
                passed <= MOST_WITH,
                "more than {MOST_WITH} registries anchored this checksum after the block: name one to look in it"
            );
            // The registry's other rows this way are past it too: on to its last record, or
            // to the next registry.
            let next = if newest { last } else { u64::MAX };
            let next = sum_key(checksum, &[registry, next]);
            rows.set_mode(IteratorMode::From(&next, direction));
        }
        if newest {
            found.reverse();
        }
        Ok(found)
    }

    fn index_at(&self, name: &str, key: &[u8]) -> eyre::Result<Option<u64>> {
        let row = self.db.get_cf(cf(&self.db, name), key)?;
        row.map(|row| last_u64(&row)).transpose()
    }

    /// The highest number below `bound` that a key of `prefix` ends in.
    fn last_below(&self, name: &str, prefix: Vec<u8>, bound: u64) -> eyre::Result<Option<u64>> {
        let Some(last) = bound.checked_sub(1) else {
            return Ok(None);
        };
        let from = [&prefix[..], &last.to_be_bytes()].concat();
        let mode = IteratorMode::From(&from, Direction::Reverse);
        let row = self.db.iterator_cf(cf(&self.db, name), mode).next();
        match row.transpose()? {
            Some((at, _)) if at.starts_with(&prefix) => Ok(Some(last_u64(&at)?)),
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A record's leaf in `block`.
    pub(in crate::record) fn record(
        block: u64,
        registry_id: u64,
        record_id: u64,
        checksum: &str,
    ) -> Leaf {
        Leaf {
            registry_id,
            record_id,
            caller: Address::repeat_byte(0xca),
            timestamp: 1_798_003_896 + block,
            block_number: block,
            content: Content::Record {
                checksum: checksum.to_string(),
                uri: format!("https://www.courtlistener.com/opinion/{record_id}/"),
                checksum_algo: "cite-canonical-v1".to_string(),
                metadata: r#"{"cluster":1}"#.to_string(),
                status: "Active".to_string(),
            },
            // Not the content's: no test here hashes it again.
            content_hash: keccak256(checksum),
        }
    }

    /// The leaf in `block` of a registry's status change number `change`.
    pub(in crate::record) fn status(
        block: u64,
        registry_id: u64,
        change: u64,
        record_id: u64,
        index: u64,
        status: &str,
    ) -> Leaf {
        let content = Content::Status {
            change,
            index,
            status: status.to_string(),
        };
        Leaf {
            content,
            content_hash: keccak256(status),
            ..record(block, registry_id, record_id, "")
        }
    }

    /// Block `number`, of a hash no other has.
    pub(in crate::record) fn hashed(number: u64) -> BlockNumHash {
        BlockNumHash::new(number, keccak256(number.to_be_bytes()))
    }

    pub(in crate::record) fn store() -> eyre::Result<(tempfile::TempDir, Store)> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path(), 7872, Address::ZERO)?;
        Ok((dir, store))
    }

    /// Every row of the index but its stamp.
    fn rows(store: &Store) -> Vec<(&'static str, Vec<u8>, Vec<u8>)> {
        CFS.iter()
            .flat_map(|name| {
                let rows = store
                    .db
                    .iterator_cf(cf(&store.db, name), IteratorMode::Start);
                rows.map(|row| row.unwrap())
                    .filter(|(at, _)| &at[..] != KEY_LAYOUT)
                    .map(|(at, value)| (*name, at.to_vec(), value.to_vec()))
            })
            .collect()
    }

    /// Whatever blocks the leaves come in, the nodes are the tree's over them.
    #[test]
    fn nodes_are_the_trees_over_the_leaves() -> eyre::Result<()> {
        let leaves: Vec<_> = (1..=13).map(|id| record(id / 3, 5, id, "a")).collect();
        let (_dir, mut store) = store()?;
        for block in 0..=4 {
            let of_block = leaves.iter().filter(|leaf| leaf.block_number == block);
            store.append(hashed(block), of_block.cloned().collect())?;
        }

        let reader = store.reader();
        assert_eq!((reader.tip()?, reader.leaf_count()?), (Some(hashed(4)), 13));
        let hashes: Vec<_> = leaves.iter().map(|l| hash_leaf(l.commitment())).collect();
        let pair = |i: usize| hash_merge(hashes[i], hashes[i + 1]);
        let four = |i: usize| hash_merge(pair(i), pair(i + 2));
        assert_eq!(reader.node(3, 0)?, hash_merge(four(0), four(4)));
        assert_eq!(reader.node(2, 2)?, four(8));
        assert_eq!(reader.node(0, 12)?, hashes[12]);
        assert!(reader.node(1, 6).is_err(), "leaf 13 is not there yet");
        Ok(())
    }

    #[test]
    fn a_cut_leaves_what_the_kept_blocks_wrote() -> eyre::Result<()> {
        let blocks = [
            vec![record(1, 5, 1, "a"), record(1, 5, 2, "b")],
            vec![status(2, 5, 1, 1, 1, "Superseded"), record(2, 6, 1, "a")],
            vec![
                status(3, 5, 2, 1, 1, "Revoked"),
                record(3, 5, 3, "a"),
                status(3, 6, 1, 1, 1, "Revoked"),
            ],
            vec![record(4, 5, 4, "c")],
        ];
        let (_dir, mut store) = store()?;
        let mut after = vec![];
        for (block, leaves) in (1..).zip(&blocks) {
            store.append(hashed(block), leaves.clone())?;
            after.push(rows(&store));
        }
        let held = store
            .reader()
            .leaf_blocks()
            .collect::<eyre::Result<Vec<_>>>()?;
        assert_eq!(held, [4, 3, 2, 1].map(hashed));
        for block in [4, 3, 2, 1] {
            store.truncate(Some(hashed(block)))?;
            assert_eq!(rows(&store), after[block as usize - 1], "cut to {block}");
        }
        // And the same blocks write the same again.
        for (block, leaves) in (2..).zip(&blocks[1..]) {
            store.append(hashed(block), leaves.clone())?;
        }
        assert_eq!(rows(&store), after[3]);

        store.truncate(None)?;
        assert_eq!(rows(&store), []);
        Ok(())
    }

    #[test]
    fn a_cut_waits_for_the_reads_under_way() -> eyre::Result<()> {
        let (_dir, mut store) = store()?;
        store.append(hashed(1), vec![record(1, 5, 1, "a")])?;
        let reader = store.reader();
        let kept = reader.kept.read();
        let cutting = std::thread::spawn(move || store.truncate(None));
        sleep(Duration::from_millis(50));
        assert_eq!(reader.leaf_count()?, 1);
        drop(kept);
        cutting.join().unwrap()?;
        assert_eq!(reader.leaf_count()?, 0);
        Ok(())
    }

    #[test]
    fn a_status_change_is_found_by_its_number_in_its_registry() -> eyre::Result<()> {
        let (_dir, mut store) = store()?;
        store.append(
            hashed(1),
            vec![
                status(1, 5, 1, 1, 1, "x"),
                status(1, 6, 1, 1, 1, "x"),
                status(1, 5, 2, 2, 1, "x"),
            ],
        )?;
        store.append(hashed(2), vec![status(2, 5, 3, 1, 1, "y")])?;
        let reader = store.reader();
        for (registry_id, change, leaf) in [(5, 1, 0), (6, 1, 1), (5, 2, 2), (5, 3, 3)] {
            assert_eq!(reader.change(registry_id, change)?, Some(leaf));
        }
        assert_eq!(reader.change(6, 2)?, None);

        // As of each count of leaves.
        let last = |leaf_count| reader.last_status(5, 1, 1, leaf_count);
        assert_eq!((last(0)?, last(3)?, last(4)?), (None, Some(0), Some(3)));
        assert_eq!(reader.last_status(5, 1, 2, 4)?, None);
        Ok(())
    }

    #[test]
    fn a_checksum_names_the_records_that_hold_it() -> eyre::Result<()> {
        let (_dir, mut store) = store()?;
        let held = [
            record(1, 7, 1, "a"),
            record(1, 5, 2, "a"),
            record(1, 5, 9, "a"),
            record(1, 5, 3, "b"),
        ];
        store.append(hashed(1), held.to_vec())?;
        let reader = store.reader();
        for newest in [false, true] {
            // As of a block where registry 5 ends at record `five` and 7 at `seven`.
            let held = |registry_id, five, seven| {
                let last_of = |registry| Ok(if registry == 5 { five } else { seven });
                reader.records_with("a", registry_id, newest, last_of)
            };
            assert_eq!(held(None, 9, 1)?, [(5, 2), (5, 9), (7, 1)]);
            assert_eq!(held(Some(5), 9, 1)?, [(5, 2), (5, 9)]);
            assert_eq!(held(None, 2, 1)?, [(5, 2), (7, 1)]);
            assert_eq!(held(None, 1, 1)?, [(7, 1)]);
            assert_eq!(held(None, 8, 0)?, [(5, 2)]);
            assert_eq!(reader.records_with("c", None, newest, |_| Ok(1))?, []);
        }
        for (last, newest) in [(1, None), (2, Some(2)), (8, Some(2)), (9, Some(9))] {
            assert_eq!(reader.newest_with("a", 5, last)?, newest);
        }
        Ok(())
    }

    #[test]
    fn a_checksum_is_read_up_to_a_bound() -> eyre::Result<()> {
        let (_dir, mut store) = store()?;
        let many = MOST_WITH as u64 + 1;
        let leaves = (1..=many).map(|id| record(1, 5, id, "a")).collect();
        store.append(hashed(1), leaves)?;
        let reader = store.reader();
        let ids = |newest, last| {
            let rows = reader.records_with("a", Some(5), newest, |_| Ok(last));
            rows.map(|rows| rows.into_iter().map(|(_, id)| id).collect::<Vec<_>>())
        };
        assert_eq!(ids(false, many)?, (1..many).collect::<Vec<_>>());
        assert_eq!(ids(true, many)?, (2..=many).collect::<Vec<_>>());
        // Of an earlier block, the newest rows are all later ones.
        assert_eq!(ids(true, 1)?, [1]);
        Ok(())
    }

    #[test]
    fn a_lookup_past_too_many_later_registries_is_refused() -> eyre::Result<()> {
        let (_dir, mut store) = store()?;
        let many = MOST_WITH as u64 + 2;
        let leaves = (1..=many).map(|registry_id| record(1, registry_id, 1, "a"));
        store.append(hashed(1), leaves.collect())?;
        let reader = store.reader();
        // As of a block where the last registry had anchored it, and the first if `first`.
        let held = |registry_id, newest, first| {
            let last_of = |registry| Ok(u64::from(registry == many || first && registry == 1));
            reader.records_with("a", registry_id, newest, last_of)
        };
        for newest in [false, true] {
            assert_eq!(held(None, newest, true)?, [(1, 1), (many, 1)]);
            // One registry more to pass, and what was found is no answer.
            assert_eq!(
                held(None, newest, false).unwrap_err().to_string(),
                "more than 10000 registries anchored this checksum after the block: name one to look in it"
            );
        }
        assert_eq!(held(Some(many), false, false)?, [(many, 1)]);
        Ok(())
    }

    #[test]
    fn an_index_of_another_chain_starts_over() -> eyre::Result<()> {
        let dir = tempfile::tempdir()?;
        let open = |chain_id| Store::open(dir.path(), chain_id, Address::ZERO);
        open(7872)?.append(hashed(1), vec![record(1, 5, 1, "a")])?;
        assert_eq!(open(7872)?.reader().leaf_count()?, 1);
        let other = open(787223)?.reader();
        assert_eq!((other.tip()?, other.leaf_count()?), (None, 0));
        Ok(())
    }

    #[test]
    fn a_reader_waits_for_a_block_about_to_be_indexed() -> eyre::Result<()> {
        let (_dir, mut store) = store()?;
        let reader = store.reader();
        store.append(hashed(1), vec![])?;
        let indexing = std::thread::spawn(move || {
            sleep(Duration::from_millis(50));
            store.append(hashed(3), vec![])
        });
        reader.reach(3)?;
        assert_eq!(reader.tip()?, Some(hashed(3)));
        indexing.join().unwrap()?;

        // Not for one it holds or is far from, and not for ever.
        let started = Instant::now();
        reader.reach(2)?;
        reader.reach(3 + NEAR + 1)?;
        assert!(started.elapsed() < PATIENCE);
        reader.reach(4)?;
        assert!(started.elapsed() >= PATIENCE);
        Ok(())
    }
}
