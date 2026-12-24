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

    /// Index compact registries' records from their events, and answer `records` for them in
    /// calls as an ordinary registry does. Off by default: the contract alone answers only
    /// whether a checksum is anchored there.
    #[arg(
        id = "anchoring.content-index",
        long = "anchoring.content-index",
        default_value_t = false
    )]
    pub content: bool,

    /// Where the content index lives; a relative path resolves under the datadir. Deleting
    /// it costs a rebuild from the receipts.
    #[arg(
        id = "anchoring.content-index.path",
        long = "anchoring.content-index.path",
        requires = "anchoring.content-index",
        value_name = "PATH"
    )]
    pub content_path: Option<PathBuf>,
}
