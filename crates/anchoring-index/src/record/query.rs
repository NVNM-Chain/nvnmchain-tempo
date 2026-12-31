//! What the RPC answers with as of one block: the contract's state at that block, and the leaves
//! of the index that the state counts.

use alloy_primitives::{B256, U256, keccak256};
use serde::{Deserialize, Serialize};
use tempo_contracts::anchoring::{
    ANCHORING_LATEST_INDEX_SLOT, ANCHORING_PEAKS_SLOT, ANCHORING_RECORD_COUNT_SLOT,
    ANCHORING_RECORD_ID_BY_CHECKSUM_SLOT, ANCHORING_RECORDS_SLOT,
    ANCHORING_REGISTRIES_BY_CHECKSUM_SLOT, ANCHORING_TREE_SLOT,
};

use super::{
    leaf::{Content, Leaf},
    mmr::{bag, climb, hash_leaf, heights, tree_of},
    rpc::RecordsParams,
    store::Reader,
};
use crate::{
    rpc::page_limit,
    state::{Words, mapped, string},
};

/// `IAnchoring.Record`, field for field, and what set its status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub uri: String,
    pub checksum: String,
    pub checksum_algo: String,
    pub metadata: String,
    pub timestamp: String,
    /// The last one set.
    pub status: String,
    pub record_id: u64,
    /// The version: 1 unless the registry stored the record.
    pub index: u64,
    /// Whether its registry has nothing newer under the checksum.
    pub is_latest: bool,
    pub registry_id: u64,
    /// The number of the status change that set `status`, which `anchoring_getProof` takes;
    /// none if the status is as it was anchored or stored.
    pub status_change: Option<u64>,
}

/// That a leaf is in the contract's tree: hashed with its siblings it is one of `peaks`, and those
/// hash to `root`. The contract's `mmrState` at the same block gives the last three to check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proof {
    pub leaf: Leaf,
    /// Its place in the tree, from 0. Bit `n` says which side of `siblings[n]` it is on.
    pub leaf_index: u64,
    /// The lowest first.
    pub siblings: Vec<B256>,
    pub leaf_count: u64,
    /// The highest first.
    pub peaks: Vec<B256>,
    pub root: B256,
}

/// What a registry keeps of each record it anchors from now on, as the contract's `Mode`: the
/// record, a word for its checksum, or neither. A build without modes stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Stored,
    Compact,
    Events,
}

/// The contract's counts of what a registry holds, each numbered from 1, and its mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Counts {
    pub record_count: u64,
    /// Since the registry stopped storing records; an earlier change has no proof.
    pub status_change_count: u64,
    pub mode: Mode,
}

/// One block's view of the contract.
pub(super) struct View<'a, W> {
    reader: &'a Reader,
    words: &'a W,
    /// The state's, past which the index's leaves are of a later block.
    leaf_count: u64,
}

impl<'a, W: Words> View<'a, W> {
    pub(super) fn new(reader: &'a Reader, words: &'a W) -> eyre::Result<Self> {
        Ok(Self {
            reader,
            words,
            leaf_count: tree(words)?.0,
        })
    }

    /// The page of records `params` asks for and how many there are over every page; none for
    /// a combination of filters that is not served.
    pub(super) fn records(
        &self,
        params: &RecordsParams,
    ) -> eyre::Result<Option<(Vec<Record>, u64)>> {
        let page = |total| page(total, params.offset, params.limit, params.reverse).into_iter();
        let (records, total) = match (params.registry_id, &params.checksum, params.record_id) {
            (Some(registry_id), None, Some(record_id)) => {
                let record = self.record(registry_id, record_id, params.index)?;
                let total = u64::from(record.is_some());
                // A page of the one record, as of any other number of them.
                (page(total).zip(record).map(|(_, one)| one).collect(), total)
            }
            _ if params.index.is_some() => return Ok(None),
            (Some(registry_id), None, None) => {
                let total = counts(self.words, registry_id)?.record_count;
                let records = page(total)
                    .map(|record_id| self.held(registry_id, record_id))
                    .collect::<eyre::Result<_>>()?;
                (records, total)
            }
            (registry_id, Some(checksum), None) => {
                let stored = self.stored_with(checksum, registry_id)?;
                // A record past its registry's count is of a later block.
                let last_of = |registry_id| Ok(counts(self.words, registry_id)?.record_count);
                let since =
                    self.reader
                        .records_with(checksum, registry_id, params.reverse, last_of)?;
                let total = stored + since.len() as u64;
                let records = page(total)
                    .map(|position| {
                        let at = position - 1;
                        let (registry_id, record_id) = match at.checked_sub(stored) {
                            Some(at) => since[at as usize],
                            None => self.nth_stored_with(checksum, registry_id, at)?,
                        };
                        self.held(registry_id, record_id)
                    })
                    .collect::<eyre::Result<_>>()?;
                (records, total)
            }
            _ => return Ok(None),
        };
        Ok(Some((records, total)))
    }

    /// Record `record_id` as of version `index`, the latest by default; none if there is no such
    /// record or version.
    fn record(
        &self,
        registry_id: u64,
        record_id: u64,
        index: Option<u64>,
    ) -> eyre::Result<Option<Record>> {
        let count = counts(self.words, registry_id)?.record_count;
        if !(1..=count).contains(&record_id) {
            return Ok(None);
        }
        let stored = uint(
            self.words,
            mapped(record_id, mapped(registry_id, ANCHORING_LATEST_INDEX_SLOT)),
        )?;
        // One the contract does not store is a leaf, of a single version.
        let latest = stored.max(1);
        let index = index.unwrap_or(latest);
        if !(1..=latest).contains(&index) {
            return Ok(None);
        }

        let mut record = if stored == 0 {
            self.anchored(registry_id, record_id)?
        } else {
            self.stored(registry_id, record_id, index)?
        };
        let newest = self
            .reader
            .newest_with(&record.checksum, registry_id, count)?;
        record.is_latest = index == latest && newest.is_none_or(|newest| newest <= record_id);
        if let Some(leaf) =
            self.reader
                .last_status(registry_id, record_id, index, self.leaf_count)?
            && let Content::Status { change, status, .. } = self.reader.leaf(leaf)?.content
        {
            record.status = status;
            record.status_change = Some(change);
        }
        Ok(Some(record))
    }

    /// The latest version of a record the contract counts.
    fn held(&self, registry_id: u64, record_id: u64) -> eyre::Result<Record> {
        self.record(registry_id, record_id, None)?
            .ok_or_else(|| eyre::eyre!("registry {registry_id} has no record {record_id}"))
    }

    /// A record out of the contract's storage, as it is there.
    fn stored(&self, registry_id: u64, record_id: u64, index: u64) -> eyre::Result<Record> {
        let record = mapped(
            index,
            mapped(record_id, mapped(registry_id, ANCHORING_RECORDS_SLOT)),
        );
        let field = |n: u64| string(self.words, record + U256::from(n));
        Ok(Record {
            uri: field(0)?,
            checksum: field(1)?,
            checksum_algo: field(2)?,
            metadata: field(3)?,
            timestamp: field(4)?,
            status: field(5)?,
            record_id,
            index,
            is_latest: false,
            registry_id,
            status_change: None,
        })
    }

    /// A record out of its leaf, as it was anchored.
    fn anchored(&self, registry_id: u64, record_id: u64) -> eyre::Result<Record> {
        let lost =
            || eyre::eyre!("the record index lacks record {record_id} of registry {registry_id}");
        let leaf = self
            .reader
            .record(registry_id, record_id)?
            .ok_or_else(lost)?;
        let Leaf {
            timestamp, content, ..
        } = self.reader.leaf(leaf)?;
        let Content::Record {
            checksum,
            uri,
            checksum_algo,
            metadata,
            status,
        } = content
        else {
            return Err(lost());
        };
        Ok(Record {
            uri,
            checksum,
            checksum_algo,
            metadata,
            // Go's `time.Time.String()`, as the contract prints a block's time.
            timestamp: jiff::Timestamp::from_second(timestamp.try_into()?)?
                .strftime("%Y-%m-%d %H:%M:%S +0000 UTC")
                .to_string(),
            status,
            record_id,
            index: 1,
            is_latest: false,
            registry_id,
            status_change: None,
        })
    }

    /// How many records the contract stores under `checksum`: one at most in a registry.
    fn stored_with(&self, checksum: &str, registry_id: Option<u64>) -> eyre::Result<u64> {
        match registry_id {
            Some(registry_id) => Ok(self.stored_id(checksum, registry_id)?.min(1)),
            None => uint(
                self.words,
                mapped_str(checksum, ANCHORING_REGISTRIES_BY_CHECKSUM_SLOT),
            ),
        }
    }

    /// The registry and id of the record that is `at`th, from 0, of those the contract stores
    /// under `checksum`: in the order the registries anchored it.
    fn nth_stored_with(
        &self,
        checksum: &str,
        registry_id: Option<u64>,
        at: u64,
    ) -> eyre::Result<(u64, u64)> {
        let registry_id = match registry_id {
            Some(registry_id) => registry_id,
            None => {
                let list = mapped_str(checksum, ANCHORING_REGISTRIES_BY_CHECKSUM_SLOT);
                let ids = U256::from_be_bytes(keccak256(list.to_be_bytes::<32>()).0);
                // A `uint64[]`: four to a word.
                let four = self.words.word(ids + U256::from(at / 4))?.into_limbs();
                four[at as usize % 4]
            }
        };
        Ok((registry_id, self.stored_id(checksum, registry_id)?))
    }

    /// The id the contract stores `checksum` under in a registry; 0 for none.
    fn stored_id(&self, checksum: &str, registry_id: u64) -> eyre::Result<u64> {
        let ids = mapped(registry_id, ANCHORING_RECORD_ID_BY_CHECKSUM_SLOT);
        uint(self.words, mapped_str(checksum, ids))
    }

    /// The proof of leaf `index`, held to the contract's peaks; none if the state has no such
    /// leaf.
    pub(super) fn proof(&self, index: u64) -> eyre::Result<Option<Proof>> {
        if index >= self.leaf_count {
            return Ok(None);
        }
        let leaf = self.reader.leaf(index)?;

        let peaks = peaks(self.words, self.leaf_count)?;
        let (height, higher) = tree_of(self.leaf_count, index);
        let siblings = (0..height)
            .map(|height| self.reader.node(height, (index >> height) ^ 1))
            .collect::<eyre::Result<Vec<_>>>()?;
        if climb(hash_leaf(leaf.commitment()), index, &siblings) != peaks[higher] {
            eyre::bail!("the record index and the contract differ over leaf {index}");
        }
        Ok(Some(Proof {
            leaf,
            leaf_index: index,
            siblings,
            leaf_count: self.leaf_count,
            root: bag(&peaks),
            peaks,
        }))
    }
}

/// How many leaves the contract's tree has, and the block of the first; zeros while it has
/// none.
pub(super) fn tree(words: &impl Words) -> eyre::Result<(u64, u64)> {
    let [leaf_count, since, ..] = words.word(ANCHORING_TREE_SLOT)?.into_limbs();
    Ok((leaf_count, since))
}

/// The contract's peaks over `leaf_count` leaves, the highest first.
pub(super) fn peaks(words: &impl Words, leaf_count: u64) -> eyre::Result<Vec<B256>> {
    heights(leaf_count)
        .map(|height| {
            Ok(words
                .word(ANCHORING_PEAKS_SLOT + U256::from(height))?
                .into())
        })
        .collect()
}

pub(super) fn counts(words: &impl Words, registry_id: u64) -> eyre::Result<Counts> {
    let word = words.word(mapped(registry_id, ANCHORING_RECORD_COUNT_SLOT))?;
    let [record_count, status_change_count, ..] = word.into_limbs();
    // The byte above the two counts.
    let mode = match word.byte(16) {
        0 => Mode::Stored,
        1 => Mode::Compact,
        2 => Mode::Events,
        other => {
            eyre::bail!("registry {registry_id} is in mode {other}, which this node does not know")
        }
    };
    Ok(Counts {
        record_count,
        status_change_count,
        mode,
    })
}

/// The positions, from 1, that a page holds of `total`; `reverse` counts from the last.
pub(super) fn page(total: u64, offset: u64, limit: Option<u64>, reverse: bool) -> Vec<u64> {
    let offset = usize::try_from(offset).unwrap_or(usize::MAX);
    let limit = page_limit(limit);
    let all = 1..=total;
    if reverse {
        all.rev().skip(offset).take(limit).collect()
    } else {
        all.skip(offset).take(limit).collect()
    }
}

/// Where a `mapping(string => ..)` at `slot` keeps `key`.
fn mapped_str(key: &str, slot: U256) -> U256 {
    keccak256([key.as_bytes(), &slot.to_be_bytes::<32>()].concat()).into()
}

fn uint(words: &impl Words, slot: U256) -> eyre::Result<u64> {
    let [low, ..] = words.word(slot)?.into_limbs();
    Ok(low)
}

#[cfg(test)]
pub(super) mod tests {
    use test_case::test_case;

    use super::*;
    use crate::{
        record::{
            Store,
            store::tests::{hashed, record, status, store},
        },
        state::fixture::Slots,
    };

    /// The contract's storage and the index of its events.
    pub(in crate::record) struct Chain {
        pub slots: Slots,
        pub store: Store,
        block: u64,
        _dir: tempfile::TempDir,
    }

    impl Chain {
        pub(in crate::record) fn new() -> Self {
            let (dir, store) = store().unwrap();
            Self {
                slots: Slots::default(),
                store,
                block: 0,
                _dir: dir,
            }
        }

        fn put(&mut self, slot: U256, value: u64) {
            self.slots.0.insert(slot, U256::from(value));
        }

        /// A record as a registry in stored mode keeps it: `index` past 1 is a new version.
        fn store_record(&mut self, registry_id: u64, record_id: u64, index: u64, checksum: &str) {
            self.put(mapped(registry_id, ANCHORING_RECORD_COUNT_SLOT), record_id);
            let latest = mapped(record_id, mapped(registry_id, ANCHORING_LATEST_INDEX_SLOT));
            self.put(latest, index);
            let ids = mapped(registry_id, ANCHORING_RECORD_ID_BY_CHECKSUM_SLOT);
            self.put(mapped_str(checksum, ids), record_id);
            if index == 1 {
                let list = mapped_str(checksum, ANCHORING_REGISTRIES_BY_CHECKSUM_SLOT);
                let at = uint(&self.slots, list).unwrap();
                self.put(list, at + 1);
                let ids = U256::from_be_bytes(keccak256(list.to_be_bytes::<32>()).0);
                let four = self.slots.0.entry(ids + U256::from(at / 4)).or_default();
                *four |= U256::from(registry_id) << (64 * (at % 4));
            }
            let row = mapped(
                index,
                mapped(record_id, mapped(registry_id, ANCHORING_RECORDS_SLOT)),
            );
            let time = "2025-09-09 00:00:00 +0000 UTC";
            let uri = format!("https://www.courtlistener.com/opinion/{record_id}/");
            let fields = [&uri, checksum, "cite-canonical-v1", "{}", time, "Active"];
            for (n, text) in fields.into_iter().enumerate() {
                self.slots.string(row + U256::from(n), text);
            }
        }

        /// Adds `leaf` as the contract does: to its counts, its peaks and its events.
        fn anchor(&mut self, leaf: Leaf) {
            let slot = mapped(leaf.registry_id, ANCHORING_RECORD_COUNT_SLOT);
            let added = match leaf.content {
                Content::Record { .. } => {
                    let id = counts(&self.slots, leaf.registry_id).unwrap().record_count + 1;
                    assert_eq!(leaf.record_id, id);
                    U256::from(1)
                }
                Content::Status { .. } => U256::from(1) << 64,
            };
            *self.slots.0.entry(slot).or_default() += added;

            self.block += 1;
            self.store.append(hashed(self.block), vec![leaf]).unwrap();
            // The node its append ended at is the only peak it writes.
            let count = tree(&self.slots).unwrap().0 + 1;
            self.put(ANCHORING_TREE_SLOT, count);
            let height = count.trailing_zeros();
            let peak = self.store.reader().node(height, (count >> height) - 1);
            let slot = ANCHORING_PEAKS_SLOT + U256::from(height);
            self.slots.0.insert(slot, peak.unwrap().into());
        }

        fn anchor_record(&mut self, registry_id: u64, record_id: u64, checksum: &str) {
            self.anchor(record(1, registry_id, record_id, checksum));
        }

        fn set_status(&mut self, registry_id: u64, record_id: u64, index: u64, text: &str) {
            let change = counts(&self.slots, registry_id)
                .unwrap()
                .status_change_count
                + 1;
            self.anchor(status(1, registry_id, change, record_id, index, text));
        }

        fn ask(&self, params: &RecordsParams) -> eyre::Result<Option<(Vec<Record>, u64)>> {
            View::new(&self.store.reader(), &self.slots)?.records(params)
        }

        /// The registry, id and version of each record found, and the total.
        fn ids(&self, params: &RecordsParams) -> (Vec<(u64, u64, u64)>, u64) {
            let (records, total) = self.ask(params).unwrap().expect("a shape there is");
            let ids = records
                .iter()
                .map(|record| (record.registry_id, record.record_id, record.index))
                .collect();
            (ids, total)
        }

        fn one(&self, record_id: u64, index: Option<u64>) -> Record {
            let params = RecordsParams {
                index,
                ..by_id(record_id)
            };
            let (mut records, total) = self.ask(&params).unwrap().unwrap();
            assert_eq!((records.len(), total), (1, 1));
            records.remove(0)
        }
    }

    fn registry(registry_id: u64) -> RecordsParams {
        RecordsParams {
            registry_id: Some(registry_id),
            ..Default::default()
        }
    }

    fn by_id(record_id: u64) -> RecordsParams {
        RecordsParams {
            record_id: Some(record_id),
            ..registry(5)
        }
    }

    fn with_checksum(checksum: &str, params: RecordsParams) -> RecordsParams {
        RecordsParams {
            checksum: Some(checksum.to_string()),
            ..params
        }
    }

    fn paged(offset: u64, limit: u64, reverse: bool, params: RecordsParams) -> RecordsParams {
        RecordsParams {
            offset,
            limit: Some(limit),
            reverse,
            ..params
        }
    }

    /// A stored record and an anchored one answer every shape alike.
    #[test_case(false)]
    #[test_case(true)]
    fn a_registry_answers_every_shape(anchored: bool) {
        let mut chain = Chain::new();
        for (record_id, checksum) in [(1, "a"), (2, "b")] {
            if anchored {
                chain.anchor_record(5, record_id, checksum);
            } else {
                chain.store_record(5, record_id, 1, checksum);
            }
        }
        let (one, two) = ((5, 1, 1), (5, 2, 1));
        for (params, ids, total) in [
            (by_id(2), vec![two], 1),
            (paged(1, 1, false, by_id(2)), vec![], 1),
            (registry(5), vec![one, two], 2),
            (paged(1, 1, false, registry(5)), vec![two], 2),
            (paged(0, 1, true, registry(5)), vec![two], 2),
            (paged(2, 0, false, registry(5)), vec![], 2),
            (with_checksum("b", registry(5)), vec![two], 1),
            (with_checksum("b", RecordsParams::default()), vec![two], 1),
            // What is not there is no error.
            (by_id(0), vec![], 0),
            (by_id(3), vec![], 0),
            (with_checksum("c", registry(5)), vec![], 0),
            (with_checksum("a", registry(6)), vec![], 0),
            (registry(6), vec![], 0),
        ] {
            assert_eq!(chain.ids(&params), (ids, total), "{params:?}");
        }
        for index in [0, 2] {
            let params = RecordsParams {
                index: Some(index),
                ..by_id(1)
            };
            assert_eq!(chain.ids(&params), (vec![], 0));
        }

        let timestamp = if anchored {
            "2026-12-23 05:31:37 +0000 UTC"
        } else {
            "2025-09-09 00:00:00 +0000 UTC"
        };
        let metadata = if anchored { r#"{"cluster":1}"# } else { "{}" };
        assert_eq!(
            chain.one(1, Some(1)),
            Record {
                uri: "https://www.courtlistener.com/opinion/1/".to_string(),
                checksum: "a".to_string(),
                checksum_algo: "cite-canonical-v1".to_string(),
                metadata: metadata.to_string(),
                timestamp: timestamp.to_string(),
                status: "Active".to_string(),
                record_id: 1,
                index: 1,
                is_latest: true,
                registry_id: 5,
                status_change: None,
            }
        );
    }

    /// A registry that stops storing records goes on: its stored records keep their versions, and
    /// a checksum anchored again is a new record.
    #[test]
    fn a_checksum_anchored_again_supersedes_the_stored_record() {
        let mut chain = Chain::new();
        chain.store_record(5, 1, 1, "a");
        chain.store_record(5, 1, 2, "a");
        assert!(chain.one(1, None).is_latest);
        chain.anchor_record(5, 2, "a");
        chain.anchor_record(5, 3, "a");

        let a = with_checksum("a", registry(5));
        assert_eq!(chain.ids(&a), (vec![(5, 1, 2), (5, 2, 1), (5, 3, 1)], 3));
        assert_eq!(
            chain.ids(&paged(0, 1, true, a)),
            (vec![(5, 3, 1)], 3),
            "the latest"
        );
        for (record_id, index, latest) in
            [(1, 1, false), (1, 2, false), (2, 1, false), (3, 1, true)]
        {
            assert_eq!(chain.one(record_id, Some(index)).is_latest, latest);
        }
    }

    #[test]
    fn a_record_has_the_last_status_set_on_its_version() {
        let mut chain = Chain::new();
        chain.store_record(5, 1, 1, "a");
        chain.store_record(5, 1, 2, "a");
        chain.anchor_record(5, 2, "b");
        chain.set_status(5, 1, 1, "Superseded");
        chain.set_status(5, 2, 1, "Disputed");
        chain.set_status(5, 2, 1, "Revoked");
        // Of a version there is not.
        chain.set_status(5, 2, 9, "Nothing");
        for (record_id, index, status, change) in [
            (1, 1, "Superseded", Some(1)),
            (1, 2, "Active", None),
            (2, 1, "Revoked", Some(3)),
        ] {
            let record = chain.one(record_id, Some(index));
            assert_eq!((&*record.status, record.status_change), (status, change));
        }
    }

    /// The records under a checksum in every registry: the stored ones in the order the contract
    /// lists them, then the anchored ones.
    #[test]
    fn a_checksum_is_found_in_every_registry() {
        let mut chain = Chain::new();
        let stored = [3, 1, 9, 4, 8];
        for registry_id in stored {
            chain.store_record(registry_id, 1, 1, "a");
        }
        chain.anchor_record(7, 1, "a");
        chain.anchor_record(3, 2, "a");
        let mut all: Vec<_> = stored.into_iter().map(|id| (id, 1, 1)).collect();
        all.extend([(3, 2, 1), (7, 1, 1)]);

        let everywhere = || with_checksum("a", RecordsParams::default());
        assert_eq!(chain.ids(&everywhere()), (all.clone(), 7));
        assert_eq!(
            chain.ids(&paged(4, 2, false, everywhere())),
            (all[4..6].to_vec(), 7)
        );
        all.reverse();
        assert_eq!(
            chain.ids(&paged(1, 3, true, everywhere())),
            (all[1..4].to_vec(), 7)
        );
    }

    /// The index is ahead of the state read: what a later block anchored is not in the answer.
    #[test]
    fn an_answer_is_as_of_the_states_block() -> eyre::Result<()> {
        let mut chain = Chain::new();
        chain.store_record(5, 1, 1, "a");
        chain.anchor_record(5, 2, "b");
        let earlier = Slots(chain.slots.0.clone());
        chain.anchor_record(5, 3, "a");
        chain.anchor_record(6, 1, "a");
        chain.set_status(5, 2, 1, "Revoked");

        let reader = chain.store.reader();
        let proof = View::new(&reader, &chain.slots)?.proof(3)?.expect("a leaf");
        assert_eq!(proof.leaf_count, 4);

        chain.slots = earlier;
        assert_eq!(chain.ids(&registry(5)).0, [(5, 1, 1), (5, 2, 1)]);
        for reverse in [false, true] {
            let all = paged(0, 50, reverse, with_checksum("a", RecordsParams::default()));
            assert_eq!(chain.ids(&all), (vec![(5, 1, 1)], 1));
        }
        assert!(chain.one(1, None).is_latest);
        assert_eq!(chain.one(2, None).status_change, None);
        let view = View::new(&reader, &chain.slots)?;
        assert_eq!(view.proof(0)?.expect("a leaf").leaf_count, 1);
        assert_eq!(view.proof(1)?, None);
        Ok(())
    }

    #[test]
    fn every_leaf_is_proven_against_the_contracts_peaks() -> eyre::Result<()> {
        let mut chain = Chain::new();
        for id in 1..=21 {
            chain.anchor_record(5, id, "a");
            let reader = chain.store.reader();
            let view = View::new(&reader, &chain.slots)?;
            for index in 0..id {
                let proof = view.proof(index)?.expect("a leaf");
                assert_eq!(proof.leaf.record_id, index + 1);
                assert_eq!((proof.leaf_index, proof.leaf_count), (index, id));
                let peak = climb(hash_leaf(proof.leaf.commitment()), index, &proof.siblings);
                assert_eq!(peak, proof.peaks[tree_of(id, index).1]);
                assert_eq!(proof.root, bag(&proof.peaks));
            }
        }

        // The contract hashed something else.
        chain.slots.0.insert(ANCHORING_PEAKS_SLOT, U256::from(1));
        let reader = chain.store.reader();
        let view = View::new(&reader, &chain.slots)?;
        assert!(view.proof(0).is_ok(), "under another peak");
        assert_eq!(
            view.proof(20).unwrap_err().to_string(),
            "the record index and the contract differ over leaf 20"
        );
        Ok(())
    }

    #[test]
    fn a_record_the_index_lacks_is_an_error() {
        let mut chain = Chain::new();
        chain.anchor_record(5, 1, "a");
        chain.put(mapped(5, ANCHORING_RECORD_COUNT_SLOT), 2);
        for params in [by_id(2), registry(5)] {
            assert_eq!(
                chain.ask(&params).unwrap_err().to_string(),
                "the record index lacks record 2 of registry 5"
            );
        }
    }

    #[test_case(0 => Ok(Mode::Stored))]
    #[test_case(1 => Ok(Mode::Compact))]
    #[test_case(2 => Ok(Mode::Events))]
    #[test_case(3 => Err("registry 5 is in mode 3, which this node does not know".to_string()))]
    fn a_registry_is_in_the_mode_above_its_counts(mode: u64) -> Result<Mode, String> {
        let mut slots = Slots::default();
        let word = U256::from(mode) << 128 | U256::from(7) << 64 | U256::from(9);
        slots.0.insert(mapped(5, ANCHORING_RECORD_COUNT_SLOT), word);
        let counts = counts(&slots, 5).map_err(|error| error.to_string())?;
        assert_eq!((counts.record_count, counts.status_change_count), (9, 7));
        Ok(counts.mode)
    }

    #[test_case(RecordsParams::default(); "nothing")]
    #[test_case(RecordsParams { index: Some(1), ..registry(5) }; "a version of a registry")]
    #[test_case(RecordsParams { index: Some(1), ..with_checksum("a", registry(5)) }; "a version of a checksum")]
    #[test_case(with_checksum("a", by_id(1)); "a checksum and an id")]
    #[test_case(RecordsParams { registry_id: None, ..by_id(1) }; "an id of no registry")]
    fn a_shape_there_is_not_is_refused(params: RecordsParams) {
        assert_eq!(Chain::new().ask(&params).unwrap(), None);
    }

    #[test_case(0, None, false => (1, 50, 50))]
    #[test_case(0, Some(0), false => (1, 50, 50))]
    #[test_case(0, Some(500), false => (1, 200, 200))]
    #[test_case(199, Some(7), false => (200, 201, 2))]
    #[test_case(199, Some(7), true => (2, 1, 2))]
    fn a_page_is_bounded(offset: u64, limit: Option<u64>, reverse: bool) -> (u64, u64, usize) {
        let page = page(201, offset, limit, reverse);
        (page[0], page[page.len() - 1], page.len())
    }
}
