use std::path::PathBuf;

use clap::Args;

#[derive(Debug, Clone, Default, Args, PartialEq, Eq)]
#[command(next_help_heading = "Anchoring indexes")]
pub struct AnchoringIndexArgs {
    /// Index the anchoring contract's registry names and serve
    /// `anchoring_searchRegistriesByName` from them. Off by default: the contract answers an
    /// exact name without it.
    #[arg(
        id = "anchoring.name-index",
        long = "anchoring.name-index",
        default_value_t = false
    )]
    pub enabled: bool,

    /// Where the index lives; a relative path resolves under the datadir. Deleting it costs
    /// a rebuild from the contract.
    // The field name alone is the id, and reth already has a `path`.
    #[arg(
        id = "anchoring.name-index.path",
        long = "anchoring.name-index.path",
        requires = "anchoring.name-index",
        value_name = "PATH"
    )]
    pub path: Option<PathBuf>,

    /// Index the records the anchoring contract emits, and serve `anchoring_getRecords`,
    /// `anchoring_getRegistries` and `anchoring_getProof`. Off by default. Turn it on before the
    /// contract stops storing records: later, it needs the state and receipts since then. On a
    /// node that prunes them, the index stops once a record is in a block the node no longer
    /// keeps.
    #[arg(
        id = "anchoring.record-index",
        long = "anchoring.record-index",
        default_value_t = false
    )]
    pub records: bool,

    /// Where the record index lives; a relative path resolves under the datadir. Deleting it
    /// costs a rebuild from the receipts.
    #[arg(
        id = "anchoring.record-index.path",
        long = "anchoring.record-index.path",
        requires = "anchoring.record-index",
        value_name = "PATH"
    )]
    pub records_path: Option<PathBuf>,
}
