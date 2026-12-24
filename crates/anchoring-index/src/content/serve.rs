//! What `records` answers for a compact registry, as it does for an ordinary one.
//!
//! The index's rows count only where the contract's word for the record agrees: the latest
//! version is held against its hash, an earlier one is as the index has it. A status is the
//! last one set by the block the call reads.

use alloy_primitives::{U256, keccak256};
use alloy_sol_types::{SolCall, SolValue, sol};

use super::store::{Reader, Version};
use crate::state::{Words, mapped, string};

sol! {
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Record {
        string uri;
        string checksum;
        string checksumAlgo;
        string metadata;
        string timestamp;
        string status;
        uint64 recordId;
        uint64 index;
        bool isLatest;
        uint64 registryId;
    }

    #[derive(Default)]
    struct PageRequest {
        bytes key;
        uint64 offset;
        uint64 limit;
        bool countTotal;
        bool reverse;
    }

    #[derive(Default)]
    struct PageResponse {
        bytes nextKey;
        uint64 total;
    }

    function records(uint64 registryId, string checksum, uint64 recordId, uint64 index, PageRequest pagination)
        external
        view
        returns (Record[] recordsOut, PageResponse paginationOut);

    event RecordData(
        uint64 indexed registryId,
        bytes32 indexed checksumHash,
        uint64 indexed recordId,
        uint64 index,
        string checksum,
        string uri,
        string checksumAlgo,
        string metadata,
        string status
    );

    event UpdateRecordStatus(address indexed caller, uint64 registryId, uint64 recordId, uint64 index, string status);
}

/// The contract's mappings, by their slots in its `layout/anchoring.json`.
const LATEST_INDEX: U256 = U256::from_limbs([6, 0, 0, 0]);
const RECORDS: U256 = U256::from_limbs([7, 0, 0, 0]);
const RECORD_ID_BY_CHECKSUM: U256 = U256::from_limbs([8, 0, 0, 0]);
const REGISTRIES_BY_CHECKSUM: U256 = U256::from_limbs([9, 0, 0, 0]);
const COMPACT_NEXT: U256 = U256::from_limbs([12, 0, 0, 0]);
const COMPACT_RECORD: U256 = U256::from_limbs([13, 0, 0, 0]);

/// The contract's own page sizes.
const DEFAULT_PAGE_LIMIT: u64 = 50;
const MAX_PAGE_LIMIT: u64 = 200;

/// The contract's own refusals, word for word.
const NOT_FOUND: &str = "record does not exist";
const OFFSET_ONLY: &str = "pagination key not supported; page by offset";

/// What the node answers the contract's offer of a `records` call.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Answer {
    /// Nothing to add: the contract answers as it does without a node serving it.
    Unserved,
    /// The records the call returns.
    Records(Vec<Record>),
    /// The reason the call reverts with.
    Refused(&'static str),
}

/// What the contract keeps of a compact record: its `CompactRecord`, less the block.
struct Kept {
    record_id: u64,
    /// The latest version's, zero for a checksum the registry lacks.
    index: u64,
    content_hash: U256,
}

/// Where a `mapping(string => ..)` at `slot` keeps `key`.
fn mapped_str(key: &str, slot: U256) -> U256 {
    keccak256([key.as_bytes(), &slot.to_be_bytes::<32>()].concat()).into()
}

fn uint(words: &impl Words, slot: U256) -> eyre::Result<u64> {
    Ok(words.word(slot)?.saturating_to())
}

fn kept(words: &impl Words, registry_id: u64, checksum: &str) -> eyre::Result<Kept> {
    let word = words.word(mapped_str(checksum, mapped(registry_id, COMPACT_RECORD)))?;
    let [low, ..] = word.into_limbs();
    Ok(Kept {
        record_id: low & ((1 << 40) - 1),
        index: (low >> 40) & 0xffff,
        content_hash: word >> 128,
    })
}

/// [`kept`] by record id, through the checksum its first version was indexed with; none where
/// the index is out of step with the chain.
fn kept_by_id(
    reader: &Reader,
    words: &impl Words,
    registry_id: u64,
    record_id: u64,
) -> eyre::Result<Option<Kept>> {
    let Some(first) = reader.version(registry_id, record_id, 1)? else {
        return Ok(None);
    };
    let kept = kept(words, registry_id, &first.checksum)?;
    Ok((kept.record_id == record_id).then_some(kept))
}

/// Version `index` of a compact record as `block` left it; none where the index does not hold
/// it as the chain does.
fn compact(
    reader: &Reader,
    registry_id: u64,
    kept: &Kept,
    index: u64,
    block: u64,
) -> eyre::Result<Option<Record>> {
    let Some(version) = reader.version(registry_id, kept.record_id, index)? else {
        return Ok(None);
    };
    let Version {
        block: anchored,
        time,
        checksum,
        uri,
        checksum_algo,
        metadata,
        status,
    } = version;
    let content = (&uri, &checksum_algo, &metadata, &status).abi_encode_params();
    if index == kept.index && U256::from_be_bytes(keccak256(content).0) >> 128 != kept.content_hash
    {
        return Ok(None);
    }
    let since = reader.status_in(registry_id, kept.record_id, index, anchored..=block)?;
    Ok(Some(Record {
        uri,
        checksum,
        checksumAlgo: checksum_algo,
        metadata,
        // Go's `time.Time.String()`, as the contract prints a block's time.
        timestamp: jiff::Timestamp::from_second(time.try_into()?)?
            .strftime("%Y-%m-%d %H:%M:%S +0000 UTC")
            .to_string(),
        status: since.unwrap_or(status),
        recordId: kept.record_id,
        index,
        isLatest: index == kept.index,
        registryId: registry_id,
    }))
}

/// The latest version of `checksum`'s record in an ordinary registry, as the contract loads it.
fn ordinary(words: &impl Words, registry_id: u64, checksum: &str) -> eyre::Result<Record> {
    let ids = mapped(registry_id, RECORD_ID_BY_CHECKSUM);
    let record_id = uint(words, mapped_str(checksum, ids))?;
    let index = uint(words, mapped(record_id, mapped(registry_id, LATEST_INDEX)))?;
    let record = mapped(index, mapped(record_id, mapped(registry_id, RECORDS)));
    let field = |n: u64| string(words, record + U256::from(n));
    Ok(Record {
        uri: field(0)?,
        checksum: field(1)?,
        checksumAlgo: field(2)?,
        metadata: field(3)?,
        timestamp: field(4)?,
        status: field(5)?,
        recordId: record_id,
        index,
        isLatest: true,
        registryId: registry_id,
    })
}

/// Answers the `records` call in `calldata`, which the contract offers for a compact registry
/// or for a checksum across registries. Its state after `block` is read through `words`, and an
/// index yet to reach that block does not answer.
pub(super) fn records(
    reader: &Reader,
    words: &impl Words,
    calldata: &[u8],
    block: u64,
) -> eyre::Result<Answer> {
    let Ok(call) = recordsCall::abi_decode(calldata) else {
        return Ok(Answer::Unserved);
    };
    // Behind the block, the index would answer with a status that has changed since.
    if reader.tip()? < Some(block) {
        return Ok(Answer::Unserved);
    }
    let (registry_id, page) = (call.registryId, call.pagination);
    let limit = match page.limit {
        0 => DEFAULT_PAGE_LIMIT,
        limit => limit.min(MAX_PAGE_LIMIT),
    };

    if registry_id == 0 {
        // The ordinary registries that hold the checksum come first, as the contract lists them.
        let list = mapped_str(&call.checksum, REGISTRIES_BY_CHECKSUM);
        let listed = uint(words, list)?;
        let mut skip = page.offset.saturating_sub(listed);
        let mut held = Vec::new();
        for registry_id in reader.registries_with(&call.checksum)? {
            let kept = kept(words, registry_id, &call.checksum)?;
            match compact(reader, registry_id, &kept, kept.index, block)? {
                Some(_) if skip > 0 => skip -= 1,
                Some(record) => held.push(record),
                None => {}
            }
            if held.len() as u64 == limit {
                break;
            }
        }
        if held.is_empty() || !page.key.is_empty() {
            return Ok(Answer::Unserved);
        }

        let ids = U256::from_be_bytes(keccak256(list.to_be_bytes::<32>()).0);
        let mut found = Vec::new();
        for i in page.offset..listed.min(page.offset.saturating_add(limit)) {
            let four = words.word(ids + U256::from(i / 4))?.into_limbs();
            found.push(ordinary(words, four[i as usize % 4], &call.checksum)?);
        }
        found.extend(held);
        found.truncate(limit as usize);
        return Ok(Answer::Records(found));
    }

    let next = uint(words, mapped(registry_id, COMPACT_NEXT))?;
    if call.recordId != 0 || !call.checksum.is_empty() {
        let kept = if call.recordId == 0 {
            Some(kept(words, registry_id, &call.checksum)?)
        } else if call.recordId < next {
            kept_by_id(reader, words, registry_id, call.recordId)?
        } else {
            return Ok(Answer::Refused(NOT_FOUND));
        };
        let Some(kept) = kept else {
            return Ok(Answer::Unserved);
        };
        let index = match call.index {
            0 => kept.index,
            index if index > kept.index => return Ok(Answer::Refused(NOT_FOUND)),
            index => index,
        };
        let record = compact(reader, registry_id, &kept, index, block)?;
        return Ok(record.map_or(Answer::Unserved, |record| Answer::Records(vec![record])));
    }

    if !page.key.is_empty() {
        return Ok(Answer::Refused(OFFSET_ONLY));
    }
    let first = page.offset.saturating_add(1);
    let found = (first..next.min(first.saturating_add(limit)))
        .map(
            |record_id| match kept_by_id(reader, words, registry_id, record_id)? {
                Some(kept) => compact(reader, registry_id, &kept, kept.index, block),
                None => Ok(None),
            },
        )
        .collect::<eyre::Result<Option<Vec<_>>>>()?;
    Ok(found.map_or(Answer::Unserved, Answer::Records))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, Log, LogData, hex};
    use alloy_sol_types::SolEvent as _;

    use super::*;
    use crate::{content::Store, state::fixture::Slots};

    /// A chain's records: the contract's storage and the index of its events.
    struct Chain {
        slots: Slots,
        store: Store,
        /// The block events are logged in and calls read.
        block: u64,
        _dir: tempfile::TempDir,
    }

    fn cite(checksum: &str, name: &str) -> RecordData {
        RecordData {
            registryId: 5,
            checksumHash: keccak256(checksum),
            recordId: 1,
            index: 1,
            checksum: checksum.to_string(),
            uri: format!("https://www.courtlistener.com/?q={name}"),
            checksumAlgo: "cite-canonical-v1".to_string(),
            metadata: format!(r#"{{"name":"{name}"}}"#),
            status: "Active".to_string(),
        }
    }

    fn by_checksum(registry_id: u64, checksum: &str) -> recordsCall {
        recordsCall {
            registryId: registry_id,
            checksum: checksum.to_string(),
            recordId: 0,
            index: 0,
            pagination: PageRequest::default(),
        }
    }

    fn by_id(record_id: u64) -> recordsCall {
        recordsCall {
            recordId: record_id,
            ..by_checksum(5, "")
        }
    }

    fn paged(call: recordsCall, offset: u64, limit: u64) -> recordsCall {
        let pagination = PageRequest {
            offset,
            limit,
            ..Default::default()
        };
        recordsCall { pagination, ..call }
    }

    impl Chain {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut store = Store::open(dir.path(), 7872, Address::ZERO).unwrap();
            store.insert(1, 0, [].iter()).unwrap();
            Self {
                slots: Slots::default(),
                store,
                block: 1,
                _dir: dir,
            }
        }

        fn log(&mut self, data: LogData) {
            let address = Address::ZERO;
            self.store
                .insert(self.block, 1_798_003_896, [Log { address, data }].iter())
                .unwrap();
        }

        /// Anchors `event`'s version as `addRecord` does in a compact registry: the word, the
        /// registry's next id and the event.
        fn anchor(&mut self, event: &RecordData) {
            let content = (
                &event.uri,
                &event.checksumAlgo,
                &event.metadata,
                &event.status,
            );
            let hash = U256::from_be_bytes(keccak256(content.abi_encode_params()).0) >> 128 << 128;
            let registry = mapped(event.registryId, COMPACT_RECORD);
            self.slots.0.insert(
                mapped_str(&event.checksum, registry),
                hash | U256::from(event.index << 40 | event.recordId),
            );
            let next = self.slots.0.entry(mapped(event.registryId, COMPACT_NEXT));
            let next = next.or_default();
            *next = (*next).max(U256::from(event.recordId + 1));
            self.log(event.encode_log_data());
        }

        fn ask(&self, call: recordsCall) -> Answer {
            let reader = self.store.reader();
            records(&reader, &self.slots, &call.abi_encode(), self.block).unwrap()
        }

        /// The `(registry, record, index)` a call answers with.
        fn ids(&self, call: recordsCall) -> Vec<(u64, u64, u64)> {
            match self.ask(call) {
                Answer::Records(records) => records
                    .iter()
                    .map(|record| (record.registryId, record.recordId, record.index))
                    .collect(),
                other => panic!("{other:?}"),
            }
        }
    }

    /// Record 2 of registry 5 as a node running the contract gave it: its word, its event and
    /// the time `records` printed.
    #[test]
    fn a_record_a_node_anchored_is_served_whole() {
        let mut chain = Chain::new();
        let coe = RecordData {
            recordId: 2,
            uri: "https://www.courtlistener.com/opinion/8858017/in-re-coe/".to_string(),
            metadata: r#"{"cluster":8858017,"name":"In re Coe","year":1892}"#.to_string(),
            ..cite("1 C.C.A. 326", "")
        };
        chain.slots.0.insert(
            mapped_str("1 C.C.A. 326", mapped(5, COMPACT_RECORD)),
            U256::from_be_slice(&hex!("c16c797293e2460a5524cebec7ce23dd")) << 128
                | U256::from(12) << 88
                | U256::from(0x6b2b5cb8u64) << 56
                | U256::from(1) << 40
                | U256::from(2),
        );
        chain.log(coe.encode_log_data());

        let served = Record {
            uri: coe.uri.clone(),
            checksum: "1 C.C.A. 326".to_string(),
            checksumAlgo: "cite-canonical-v1".to_string(),
            metadata: coe.metadata.clone(),
            timestamp: "2026-12-23 05:31:36 +0000 UTC".to_string(),
            status: "Active".to_string(),
            recordId: 2,
            index: 1,
            isLatest: true,
            registryId: 5,
        };
        let call = || by_checksum(5, "1 C.C.A. 326");
        assert_eq!(chain.ask(call()), Answer::Records(vec![served]));

        // A case name the hash on chain does not commit to is not served.
        let metadata = coe.metadata.replace("Coe", "Doe");
        chain.log(RecordData { metadata, ..coe }.encode_log_data());
        assert_eq!(chain.ask(call()), Answer::Unserved);
    }

    #[test]
    fn every_shape_answers_as_an_ordinary_registry_does() {
        let mut chain = Chain::new();
        let atwood = cite("1 C.C.A. 144", "Richmond v. Atwood");
        chain.anchor(&atwood);
        chain.anchor(&RecordData {
            recordId: 2,
            ..cite("1 C.C.A. 326", "In re Coe")
        });
        chain.anchor(&RecordData {
            index: 2,
            status: "Corrected".to_string(),
            ..atwood
        });

        let version = |index, call| recordsCall { index, ..call };
        let atwood = || by_checksum(5, "1 C.C.A. 144");
        for (call, answer) in [
            (atwood(), vec![(5, 1, 2)]),
            (version(1, atwood()), vec![(5, 1, 1)]),
            (by_id(1), vec![(5, 1, 2)]),
            (version(1, by_id(1)), vec![(5, 1, 1)]),
            (by_id(0), vec![(5, 1, 2), (5, 2, 1)]),
            (paged(by_id(0), 1, 1), vec![(5, 2, 1)]),
            (paged(by_id(0), 2, 0), vec![]),
        ] {
            assert_eq!(chain.ids(call), answer);
        }
        let keyed = |mut call: recordsCall| {
            call.pagination.key = [0; 8].into();
            call
        };
        for (call, reason) in [
            (by_id(3), NOT_FOUND),
            (version(3, by_id(1)), NOT_FOUND),
            (version(3, atwood()), NOT_FOUND),
            // A page is by offset alone; one record is one whatever the cursor.
            (keyed(by_id(0)), OFFSET_ONLY),
        ] {
            assert_eq!(chain.ask(call), Answer::Refused(reason));
        }
        assert_eq!(chain.ids(keyed(by_id(1))), [(5, 1, 2)]);
        // The contract's own miss.
        assert_eq!(chain.ask(by_checksum(5, "925 F.3d 1339")), Answer::Unserved);

        // The first version, and record 2 with a status set on it a block later.
        let status = UpdateRecordStatus {
            caller: Address::ZERO,
            registryId: 5,
            recordId: 2,
            index: 1,
            status: "Superseded".to_string(),
        };
        chain.block = 2;
        chain.log(status.encode_log_data());
        for (block, call, latest, status) in [
            (2, version(1, by_id(1)), false, "Active"),
            (2, by_id(2), true, "Superseded"),
            (1, by_id(2), true, "Active"),
        ] {
            chain.block = block;
            let Answer::Records(records) = chain.ask(call) else {
                panic!("not served");
            };
            assert_eq!(
                (records[0].isLatest, records[0].status.as_str()),
                (latest, status)
            );
        }
    }

    #[test]
    fn a_record_the_index_lacks_is_left_to_the_contract() {
        let mut chain = Chain::new();
        chain.anchor(&cite("1 C.C.A. 144", "Richmond v. Atwood"));
        // Anchored on chain, its event not indexed yet.
        chain.slots.0.insert(mapped(5, COMPACT_NEXT), U256::from(3));
        for call in [by_id(2), by_id(0), paged(by_id(0), 1, 1)] {
            assert_eq!(chain.ask(call), Answer::Unserved);
        }
        assert_eq!(chain.ids(paged(by_id(0), 0, 1)), [(5, 1, 1)]);
        // Nor is a record the index holds, at a block it has yet to reach.
        chain.block = 2;
        assert_eq!(chain.ask(paged(by_id(0), 0, 1)), Answer::Unserved);
        chain.block = 1;

        // Indexed under an id its checksum's word does not name: a block the chain took back.
        let gone = RecordData {
            recordId: 2,
            ..cite("1 C.C.A. 144", "Richmond v. Atwood")
        };
        chain.log(gone.encode_log_data());
        for call in [by_id(2), by_id(0)] {
            assert_eq!(chain.ask(call), Answer::Unserved);
        }
        let not_a_call = records(&chain.store.reader(), &chain.slots, &[0; 31], 1);
        assert_eq!(not_a_call.unwrap(), Answer::Unserved);
    }

    #[test]
    fn a_page_is_as_long_as_the_contracts() {
        let mut chain = Chain::new();
        for record_id in 1..=201 {
            chain.anchor(&RecordData {
                recordId: record_id,
                ..cite(&format!("{record_id} F. 1"), "Doe v. Roe")
            });
        }
        for (offset, limit, rows) in [(0, 0, 50), (0, 7, 7), (0, 500, 200), (199, 0, 2)] {
            assert_eq!(chain.ids(paged(by_id(0), offset, limit)).len(), rows);
        }
    }

    /// The ordinary registries that hold a checksum, as the contract lists and loads them, and
    /// the compact ones after them, by id.
    #[test]
    fn a_checksum_is_found_in_compact_registries_after_ordinary_ones() {
        const COE: &str = "1 C.C.A. 326";
        let mut chain = Chain::new();
        let ordinary = [1, 3, 4, 8, 9];
        let list = mapped_str(COE, REGISTRIES_BY_CHECKSUM);
        let ids = U256::from_be_bytes(keccak256(list.to_be_bytes::<32>()).0);
        chain.slots.0.insert(list, U256::from(ordinary.len()));
        chain.slots.0.insert(ids, U256::from_limbs([1, 3, 4, 8]));
        chain.slots.0.insert(ids + U256::from(1), U256::from(9));
        for registry_id in ordinary {
            // Its record 6, at version 2.
            let ids = mapped(registry_id, RECORD_ID_BY_CHECKSUM);
            let latest = mapped(6, mapped(registry_id, LATEST_INDEX));
            chain.slots.0.insert(mapped_str(COE, ids), U256::from(6));
            chain.slots.0.insert(latest, U256::from(2));
            let record = mapped(2, mapped(6, mapped(registry_id, RECORDS)));
            let long = format!("https://www.courtlistener.com/opinion/{registry_id}/in-re-coe/");
            for (n, text) in [&long, COE, "algo", "{}", "a time", "Active"]
                .iter()
                .enumerate()
            {
                chain.slots.string(record + U256::from(n), text);
            }
        }
        let call = || by_checksum(0, COE);
        assert_eq!(chain.ask(call()), Answer::Unserved, "none compact");

        for (registry_id, record_id) in [(7, 1), (5, 2)] {
            chain.anchor(&RecordData {
                registryId: registry_id,
                recordId: record_id,
                ..cite(COE, "In re Coe")
            });
        }
        // Indexed in registry 6, where no word holds it: a block the chain took back.
        let gone = RecordData {
            registryId: 6,
            ..cite(COE, "In re Coe")
        };
        chain.log(gone.encode_log_data());
        let [one, three, four, eight, nine] = ordinary.map(|registry_id| (registry_id, 6, 2));
        let (five, seven) = ((5, 2, 1), (7, 1, 1));
        assert_eq!(
            chain.ids(call()),
            [one, three, four, eight, nine, five, seven]
        );
        for (offset, limit, answer) in [
            (3, 3, vec![eight, nine, five]),
            (6, 3, vec![seven]),
            (0, 2, vec![one, three]),
        ] {
            assert_eq!(chain.ids(paged(call(), offset, limit)), answer);
        }
        assert_eq!(
            chain.ask(paged(call(), 7, 0)),
            Answer::Unserved,
            "past them"
        );

        let Answer::Records(found) = chain.ask(paged(call(), 4, 1)) else {
            panic!("not served");
        };
        assert_eq!(
            found,
            [Record {
                uri: "https://www.courtlistener.com/opinion/9/in-re-coe/".to_string(),
                checksum: COE.to_string(),
                checksumAlgo: "algo".to_string(),
                metadata: "{}".to_string(),
                timestamp: "a time".to_string(),
                status: "Active".to_string(),
                recordId: 6,
                index: 2,
                isLatest: true,
                registryId: 9,
            }]
        );
    }
}
