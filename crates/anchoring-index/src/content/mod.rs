//! Compact registries' records, served to `eth_call` as an ordinary registry's are.
//!
//! The contract keeps one word of such a record and emits the rest as `RecordData`. This
//! indexes those events ([`exex`]) and answers `records` from them, in a precompile the contract
//! offers the call to and block execution never reaches.

pub mod exex;
mod precompile;
mod serve;
mod store;

use std::path::{Path, PathBuf};

use alloy_primitives::Address;

pub use store::Store;

/// Directory name of the index inside the node's datadir.
const INDEX_DIR: &str = "anchoring-content-index";

/// Open the index under `datadir`, for [`exex::run`] to fill and answer calls from.
pub fn open(
    datadir: &Path,
    path: Option<PathBuf>,
    chain_id: u64,
    contract: Address,
) -> eyre::Result<Store> {
    std::fs::create_dir_all(datadir)?;
    // An absolute path replaces the datadir it is joined to.
    let path = datadir.join(path.unwrap_or_else(|| INDEX_DIR.into()));
    Store::open(&path, chain_id, contract)
}
