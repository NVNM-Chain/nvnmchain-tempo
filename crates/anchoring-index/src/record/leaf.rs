//! The leaves of the contract's tree, as its events tell them.

use alloy_primitives::{Address, B256, Bytes, Log, U256, b256, keccak256};
use alloy_sol_types::{SolEvent as _, SolValue as _, sol};
use serde::{Deserialize, Serialize};

sol! {
    event AddRecord(address indexed caller, uint64 registryId, uint64 recordId, uint64 index, string checksum);

    event RecordData(
        uint64 indexed registryId,
        bytes32 indexed checksumHash,
        uint64 indexed recordId,
        string checksum,
        string uri,
        string checksumAlgo,
        string metadata,
        string status
    );

    event UpdateRecordStatus(address indexed caller, uint64 registryId, uint64 recordId, uint64 index, string status);

    event StatusChange(uint64 indexed registryId, uint64 change);
}

/// `bytes32("record")` and `bytes32("status")`, which start a leaf's encoding.
const RECORD_LEAF: B256 =
    b256!("0x7265636f72640000000000000000000000000000000000000000000000000000");
const STATUS_LEAF: B256 =
    b256!("0x7374617475730000000000000000000000000000000000000000000000000000");

/// A leaf of the contract's tree: a record or a status change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Leaf {
    pub registry_id: u64,
    pub record_id: u64,
    pub caller: Address,
    /// Its block's time, in seconds.
    pub timestamp: u64,
    /// Its block, which the leaf does not commit to.
    pub block_number: u64,
    pub content: Content,
    /// What the leaf commits to of its content: the hash of the event's bytes, which `content`
    /// shows as text and so not as they were if they are no UTF-8.
    pub content_hash: B256,
}

/// What a [`Leaf`] anchors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Content {
    Record {
        checksum: String,
        uri: String,
        checksum_algo: String,
        metadata: String,
        /// As it was anchored; a change to it is a leaf of its own.
        status: String,
    },
    Status {
        /// Its number among the registry's status changes, from 1.
        change: u64,
        /// The version it is set on: 1, but for a record from before the upgrade.
        index: u64,
        status: String,
    },
}

impl Leaf {
    /// What the contract hashes into the tree, as `IAnchoring.mmrState` documents it.
    pub(super) fn commitment(&self) -> B256 {
        let Self {
            registry_id,
            record_id,
            caller,
            content_hash,
            ..
        } = self;
        let timestamp = U256::from(self.timestamp);
        let encoded = match &self.content {
            Content::Record { .. } => (
                RECORD_LEAF,
                registry_id,
                record_id,
                caller,
                timestamp,
                content_hash,
            )
                .abi_encode(),
            Content::Status { change, index, .. } => (
                STATUS_LEAF,
                registry_id,
                change,
                record_id,
                index,
                caller,
                timestamp,
                content_hash,
            )
                .abi_encode(),
        };
        keccak256(encoded)
    }
}

/// The leaves `logs`, the contract's in one block, tell of.
pub(super) fn leaves<'a>(
    block_number: u64,
    timestamp: u64,
    logs: impl Iterator<Item = &'a Log>,
) -> Vec<Leaf> {
    let mut leaves = Vec::new();
    // `RecordData` names no caller, and follows the `AddRecord` that does.
    let mut added_by = Address::ZERO;
    // An `UpdateRecordStatus` is a leaf once its `StatusChange` follows: a build that stores
    // records emits it alone.
    let mut set = None;
    for log in logs {
        let (registry_id, record_id, caller, content, content_hash) = if let Ok(event) =
            AddRecord::decode_log_data(&log.data)
        {
            added_by = event.caller;
            continue;
        } else if let Ok(event) = RecordData::decode_log_data(&log.data) {
            let content = Content::Record {
                checksum: event.checksum,
                uri: event.uri,
                checksum_algo: event.checksumAlgo,
                metadata: event.metadata,
                status: event.status,
            };
            // The strings are the event's whole data, so it is the encoding the contract
            // hashed.
            let hash = keccak256(&log.data.data);
            (event.registryId, event.recordId, added_by, content, hash)
        } else if let Ok(event) = UpdateRecordStatus::decode_log_data(&log.data)
            && let Ok((.., status)) = <(u64, u64, u64, Bytes)>::abi_decode_params(&log.data.data)
        {
            set = Some((event, keccak256(status)));
            continue;
        } else if let Ok(StatusChange { change, .. }) = StatusChange::decode_log_data(&log.data)
            && let Some((event, hash)) = set.take()
        {
            let content = Content::Status {
                change,
                index: event.index,
                status: event.status,
            };
            (
                event.registryId,
                event.recordId,
                event.caller,
                content,
                hash,
            )
        } else {
            continue;
        };
        leaves.push(Leaf {
            registry_id,
            record_id,
            caller,
            timestamp,
            block_number,
            content,
            content_hash,
        });
    }
    leaves
}

#[cfg(test)]
mod tests {
    use alloy_primitives::LogData;

    use super::*;

    const CALLER: Address = Address::repeat_byte(0xca);

    fn log(data: LogData) -> Log {
        let address = Address::ZERO;
        Log { address, data }
    }

    /// Commitments worked out with `cast abi-encode` and `cast keccak`.
    #[test]
    fn events_tell_the_leaves_the_contract_hashed() {
        let checksum = "1 C.C.A. 326".to_string();
        let set = |status: &str| {
            let status = status.to_string();
            UpdateRecordStatus {
                caller: CALLER,
                registryId: 5,
                recordId: 2,
                index: 1,
                status,
            }
            .encode_log_data()
        };
        let logs = [
            // As a build that stores records emits it: no leaf.
            set("Revoked"),
            AddRecord {
                caller: CALLER,
                registryId: 5,
                recordId: 2,
                index: 1,
                checksum: checksum.clone(),
            }
            .encode_log_data(),
            RecordData {
                registryId: 5,
                checksumHash: keccak256(&checksum),
                recordId: 2,
                checksum,
                uri: "https://www.courtlistener.com/opinion/8858017/in-re-coe/".to_string(),
                checksumAlgo: "cite-canonical-v1".to_string(),
                metadata: r#"{"cluster":8858017}"#.to_string(),
                status: "Active".to_string(),
            }
            .encode_log_data(),
            // Another of the contract's events.
            LogData::new_unchecked(vec![B256::repeat_byte(1)], Default::default()),
            set("Superseded"),
            StatusChange {
                registryId: 5,
                change: 7,
            }
            .encode_log_data(),
        ]
        .map(log);

        let leaves = leaves(9, 1_798_003_896, logs.iter());
        assert_eq!(leaves.len(), 2);
        assert!(leaves.iter().all(|leaf| leaf.block_number == 9));
        assert_eq!(
            leaves.iter().map(Leaf::commitment).collect::<Vec<_>>(),
            [
                b256!("0x5773bebdbfa225f2f8f44a85ae2a7e6141cd1371fc5f0eef9fb9f62d099872be"),
                b256!("0x830f4e28e8ba1ce49255050c6431e832f9d2ceb0a701c579f09c6b703f3881aa"),
            ]
        );
    }

    /// The contract hashes the bytes it is given, whatever text they make.
    #[test]
    fn a_leaf_commits_to_bytes_that_are_no_text() {
        let no_text = |data: LogData| {
            let mut bytes = data.data.to_vec();
            let at = bytes.windows(3).position(|three| three == b"abc");
            bytes[at.expect("the string")] = 0xff;
            log(LogData::new_unchecked(data.topics().to_vec(), bytes.into()))
        };
        let record = no_text(
            RecordData {
                registryId: 5,
                checksumHash: B256::ZERO,
                recordId: 2,
                checksum: "1 C.C.A. 326".to_string(),
                uri: "abc".to_string(),
                checksumAlgo: String::new(),
                metadata: String::new(),
                status: "Active".to_string(),
            }
            .encode_log_data(),
        );
        let status = no_text(
            UpdateRecordStatus {
                caller: CALLER,
                registryId: 5,
                recordId: 2,
                index: 1,
                status: "abc".to_string(),
            }
            .encode_log_data(),
        );

        let change = StatusChange {
            registryId: 5,
            change: 1,
        };
        let change = log(change.encode_log_data());
        let leaves = leaves(9, 1_798_003_896, [&record, &status, &change].into_iter());
        let Content::Record { uri, .. } = &leaves[0].content else {
            panic!("the first is the record");
        };
        assert_eq!(uri, "\u{fffd}bc");
        assert_eq!(leaves[0].content_hash, keccak256(&record.data.data));
        assert_eq!(leaves[1].content_hash, keccak256([0xff, b'b', b'c']));
    }
}
