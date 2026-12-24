//! Records served over RPC, whether the contract stores them or only commits to them.
//!
//! Since its upgrade the contract keeps no record: it emits each one, and each status change, and
//! adds it as a leaf to one Merkle Mountain Range. This indexes those leaves ([`exex`]), reads the
//! records from before out of the contract's storage, and answers from both alike ([`rpc`]).

pub mod exex;
mod leaf;
mod mmr;
mod query;
pub mod rpc;
mod store;

use std::path::{Path, PathBuf};

use alloy_primitives::Address;

pub use leaf::{Content, Leaf};
pub use query::{Proof, Record};
pub use rpc::{RecordsApiServer, RecordsRpc};
pub use store::{Reader, Store};

/// Directory name of the index inside the node's datadir.
const INDEX_DIR: &str = "anchoring-record-index";

/// Open the index under `datadir`: the handle [`exex::run`] fills it through and the one
/// [`RecordsRpc`] reads.
pub fn open(
    datadir: &Path,
    path: Option<PathBuf>,
    chain_id: u64,
    contract: Address,
) -> eyre::Result<(Store, Reader)> {
    std::fs::create_dir_all(datadir)?;
    // An absolute path replaces the datadir it is joined to.
    let path = datadir.join(path.unwrap_or_else(|| INDEX_DIR.into()));
    let store = Store::open(&path, chain_id, contract)?;
    let reader = store.reader();
    Ok((store, reader))
}
