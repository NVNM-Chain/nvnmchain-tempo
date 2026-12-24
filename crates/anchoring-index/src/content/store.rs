//! Compact records as the contract's events hold them, in RocksDB.
//!
//! `ver` holds each version under its registry, record and index, `status` each one set on it
//! since under the block that set it, and `sum` the registries a checksum's hash is anchored in,
//! which the contract lists for ordinary ones alone.

use std::{
    ops::RangeInclusive,
    path::Path,
    sync::Arc,
    thread::sleep,
    time::{Duration, Instant},
};

use alloy_primitives::{Address, Log, keccak256};
use alloy_rlp::{RlpDecodable, RlpEncodable};
use alloy_sol_types::SolEvent as _;
use rocksdb::{DB, Direction, IteratorMode, Options, WriteBatch};

use super::serve::{RecordData, UpdateRecordStatus};
use crate::store::{cf, open_db};

/// Bump when a key or value changes shape; an index stamped otherwise is rebuilt.
const LAYOUT: &str = "anchoring-content-index/2";

const CF_META: &str = "meta";
const CF_VER: &str = "ver";
const CF_STATUS: &str = "status";
const CF_SUM: &str = "sum";
const CFS: [&str; 4] = [CF_META, CF_VER, CF_STATUS, CF_SUM];

const KEY_LAYOUT: &[u8] = b"layout";
const KEY_TIP: &[u8] = b"tip";

/// The longest [`Reader::reach`] waits, where the index is milliseconds behind the head.
const PATIENCE: Duration = Duration::from_secs(1);

/// One version of a compact record: its event's content, and the number and time of its block.
#[derive(Clone, Debug, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub(super) struct Version {
    pub block: u64,
    pub time: u64,
    pub checksum: String,
    pub uri: String,
    pub checksum_algo: String,
    pub metadata: String,
    pub status: String,
}

/// The writing half, owned by the ExEx alone.
#[derive(Debug)]
pub struct Store {
    db: Arc<DB>,
}

/// The read half, shared by every call the node answers.
#[derive(Clone, Debug)]
pub(super) struct Reader {
    db: Arc<DB>,
}

fn key(registry_id: u64, record_id: u64, index: u64) -> Vec<u8> {
    [registry_id, record_id, index]
        .map(u64::to_be_bytes)
        .concat()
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
        Ok(Self { db: Arc::new(db) })
    }

    pub(super) fn reader(&self) -> Reader {
        Reader {
            db: self.db.clone(),
        }
    }

    /// Add what the contract's `logs` in `block` say and move the tip to it, in one write.
    pub(super) fn insert<'a>(
        &mut self,
        block: u64,
        time: u64,
        logs: impl Iterator<Item = &'a Log>,
    ) -> eyre::Result<()> {
        let [meta, ver, statuses, sum] = CFS.map(|name| cf(&self.db, name));
        let number = block.to_be_bytes();
        let mut batch = WriteBatch::default();
        for log in logs {
            if let Ok(event) = RecordData::decode_log_data(&log.data) {
                let at = key(event.registryId, event.recordId, event.index);
                // A status set before the version was anchored is not its own: this drops one
                // set earlier in the block, and a read starts at the version's block.
                batch.delete_cf(statuses, [at.as_slice(), &number].concat());
                if event.index == 1 {
                    let registry_id = event.registryId.to_be_bytes();
                    batch.put_cf(sum, [&event.checksumHash[..], &registry_id].concat(), b"");
                }
                let version = Version {
                    block,
                    time,
                    checksum: event.checksum,
                    uri: event.uri,
                    checksum_algo: event.checksumAlgo,
                    metadata: event.metadata,
                    status: event.status,
                };
                batch.put_cf(ver, at, alloy_rlp::encode(version));
            } else if let Ok(event) = UpdateRecordStatus::decode_log_data(&log.data) {
                let at = key(event.registryId, event.recordId, event.index);
                batch.put_cf(statuses, [at.as_slice(), &number].concat(), event.status);
            }
        }
        batch.put_cf(meta, KEY_TIP, number);
        Ok(self.db.write(batch)?)
    }

    /// Forget every row, for a rebuild.
    pub(super) fn clear(&mut self) -> eyre::Result<()> {
        let mut batch = WriteBatch::default();
        for name in [CF_VER, CF_STATUS, CF_SUM] {
            // No key is this long, so the bound is past the last.
            batch.delete_range_cf(cf(&self.db, name), &[][..], &[u8::MAX; 128][..]);
        }
        batch.delete_cf(cf(&self.db, CF_META), KEY_TIP);
        Ok(self.db.write(batch)?)
    }
}

impl Reader {
    /// The block the index holds every event up to; none before the first.
    pub(super) fn tip(&self) -> eyre::Result<Option<u64>> {
        self.db
            .get_cf(cf(&self.db, CF_META), KEY_TIP)?
            .map(|tip| Ok(u64::from_be_bytes(tip.as_slice().try_into()?)))
            .transpose()
    }

    /// Wait for the index to hold `block`, one the node has.
    pub(super) fn reach(&self, block: u64) -> eyre::Result<()> {
        let started = Instant::now();
        while self.tip()? < Some(block) && started.elapsed() < PATIENCE {
            sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    /// Version `index` of a record as it was anchored, if the index holds it.
    pub(super) fn version(
        &self,
        registry_id: u64,
        record_id: u64,
        index: u64,
    ) -> eyre::Result<Option<Version>> {
        self.db
            .get_cf(cf(&self.db, CF_VER), key(registry_id, record_id, index))?
            .map(|row| Ok(alloy_rlp::decode_exact(row)?))
            .transpose()
    }

    /// The last status set on version `index` in `blocks`, if one was.
    pub(super) fn status_in(
        &self,
        registry_id: u64,
        record_id: u64,
        index: u64,
        blocks: RangeInclusive<u64>,
    ) -> eyre::Result<Option<String>> {
        let version = key(registry_id, record_id, index);
        let last = [version.as_slice(), &blocks.end().to_be_bytes()].concat();
        let mode = IteratorMode::From(&last, Direction::Reverse);
        let Some(row) = self.db.iterator_cf(cf(&self.db, CF_STATUS), mode).next() else {
            return Ok(None);
        };
        let (at, status) = row?;
        match at.strip_prefix(version.as_slice()) {
            Some(block) if u64::from_be_bytes(block.try_into()?) >= *blocks.start() => {
                Ok(Some(String::from_utf8(status.into())?))
            }
            _ => Ok(None),
        }
    }

    /// The compact registries `checksum` was anchored in, by id.
    pub(super) fn registries_with(&self, checksum: &str) -> eyre::Result<Vec<u64>> {
        let hash = keccak256(checksum);
        let mut registries = Vec::new();
        for row in self.db.prefix_iterator_cf(cf(&self.db, CF_SUM), hash) {
            let (held, _) = row?;
            let Some(registry_id) = held.strip_prefix(hash.as_slice()) else {
                break;
            };
            registries.push(u64::from_be_bytes(registry_id.try_into()?));
        }
        Ok(registries)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in crate::content) fn record(
        registry_id: u64,
        record_id: u64,
        index: u64,
        checksum: &str,
    ) -> Log {
        let data = RecordData {
            registryId: registry_id,
            checksumHash: keccak256(checksum),
            recordId: record_id,
            index,
            checksum: checksum.to_string(),
            uri: "https://www.courtlistener.com/opinion/8858017/in-re-coe/".to_string(),
            checksumAlgo: "cite-canonical-v1".to_string(),
            metadata: "{}".to_string(),
            status: "Active".to_string(),
        }
        .encode_log_data();
        Log {
            address: Address::ZERO,
            data,
        }
    }

    fn status(registry_id: u64, record_id: u64, index: u64, status: &str) -> Log {
        let data = UpdateRecordStatus {
            caller: Address::ZERO,
            registryId: registry_id,
            recordId: record_id,
            index,
            status: status.to_string(),
        }
        .encode_log_data();
        Log {
            address: Address::ZERO,
            data,
        }
    }

    #[test]
    fn a_version_reads_back_with_the_status_a_block_left_it() -> eyre::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path(), 7872, Address::ZERO)?;
        let reader = store.reader();
        assert_eq!(reader.tip()?, None);

        let logs = [
            record(5, 2, 1, "1 C.C.A. 326"),
            status(5, 2, 1, "Corrected"),
            // Before its version is anchored, which starts with a status of its own.
            status(5, 2, 2, "Corrected"),
        ];
        store.insert(12, 1_798_003_896, logs.iter())?;
        let first = reader.version(5, 2, 1)?.expect("indexed");
        assert_eq!(
            (first.block, first.time, first.status.as_str()),
            (12, 1_798_003_896, "Active")
        );
        assert_eq!(reader.version(5, 2, 2)?, None);

        // Version 2 again starts with its own, after one set earlier in its block.
        let logs = [
            status(5, 2, 2, "Corrected"),
            record(5, 2, 2, "1 C.C.A. 326"),
        ];
        store.insert(13, 0, logs.iter())?;
        store.insert(15, 0, [status(5, 2, 1, "Superseded")].iter())?;
        for (index, blocks, set) in [
            (1, 12..=12, Some("Corrected")),
            (1, 12..=14, Some("Corrected")),
            (1, 12..=15, Some("Superseded")),
            (1, 12..=u64::MAX, Some("Superseded")),
            (1, 16..=u64::MAX, None),
            (2, 13..=u64::MAX, None),
        ] {
            assert_eq!(reader.status_in(5, 2, index, blocks)?.as_deref(), set);
        }
        assert_eq!(reader.tip()?, Some(15));

        store.clear()?;
        assert_eq!((reader.tip()?, reader.version(5, 2, 1)?), (None, None));
        assert_eq!(reader.registries_with("1 C.C.A. 326")?, [0u64; 0]);
        Ok(())
    }

    #[test]
    fn a_checksum_names_the_registries_that_hold_it() -> eyre::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path(), 7872, Address::ZERO)?;
        let logs = [
            record(7, 1, 1, "1 C.C.A. 326"),
            record(5, 2, 1, "1 C.C.A. 326"),
            record(5, 2, 2, "1 C.C.A. 326"),
            record(6, 1, 1, "1 C.C.A. 144"),
        ];
        store.insert(1, 0, logs.iter())?;
        let reader = store.reader();
        for (checksum, held) in [
            ("1 C.C.A. 326", vec![5, 7]),
            ("1 C.C.A. 144", vec![6]),
            ("925 F.3d 1339", vec![]),
        ] {
            assert_eq!(reader.registries_with(checksum)?, held);
        }
        Ok(())
    }

    #[test]
    fn an_index_of_another_chain_starts_over() -> eyre::Result<()> {
        let dir = tempfile::tempdir()?;
        let open = |chain_id| Store::open(dir.path(), chain_id, Address::ZERO);
        open(7872)?.insert(1, 0, [].iter())?;
        assert_eq!(open(7872)?.reader().tip()?, Some(1));
        assert_eq!(open(787223)?.reader().tip()?, None);
        Ok(())
    }

    #[test]
    fn a_call_waits_for_its_block_to_be_indexed() -> eyre::Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path(), 7872, Address::ZERO)?;
        let reader = store.reader();
        let indexing = std::thread::spawn(move || {
            sleep(Duration::from_millis(50));
            store.insert(3, 0, [].iter())
        });
        reader.reach(3)?;
        assert_eq!(reader.tip()?, Some(3));
        indexing.join().unwrap()?;

        // Not for one it holds, and not for ever.
        let started = Instant::now();
        reader.reach(2)?;
        assert!(started.elapsed() < PATIENCE);
        reader.reach(4)?;
        assert!(started.elapsed() >= PATIENCE);
        Ok(())
    }
}
