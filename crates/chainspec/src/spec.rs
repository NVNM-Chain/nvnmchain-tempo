pub use tempo_hardfork::constants::gas::*;

use crate::{
    bootnodes::{moderato_nodes, nvnm_testnet_nodes, presto_nodes},
    network_identity::NetworkIdentity,
};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use alloy_eips::eip7840::BlobParams;
use alloy_genesis::Genesis;
use alloy_primitives::{Address, B256, U256};
use core::{num::NonZeroU64, ops::RangeInclusive};
use once_cell as _;
#[cfg(not(feature = "std"))]
use once_cell::sync::Lazy as LazyLock;
use reth_chainspec::{
    BaseFeeParams, Chain, ChainSpec, DepositContract, DisplayHardforks, EthChainSpec,
    EthereumHardfork, EthereumHardforks, ForkCondition, ForkFilter, ForkId, Hardfork, Hardforks,
    Head,
};
use reth_network_peers::NodeRecord;
#[cfg(feature = "std")]
use std::sync::LazyLock;
use tempo_hardfork::TempoHardfork;
use tempo_nvnm_hardfork::NvnmHardfork;
use tempo_primitives::TempoHeader;

/// The base fee floors a genesis config may name: from a twentieth of TIP-1067's, as that floor is
/// of its cap, up to it.
pub const BASE_FEE_FLOOR_BOUNDS: RangeInclusive<u64> =
    TEMPO_T7_BASE_FEE_FLOOR / 20..=TEMPO_T7_BASE_FEE_FLOOR;

// End-of-block system transactions
pub const SYSTEM_TX_COUNT: usize = 1;
pub const SYSTEM_TX_ADDRESSES: [Address; SYSTEM_TX_COUNT] = [Address::ZERO];

/// Generates [`TempoGenesisInfo`] with one `<fork>_time` field per post-Genesis hardfork.
macro_rules! tempo_genesis_info {
    ($($variant:ident),* $(,)?) => {
        paste::paste! {
            /// Tempo genesis info extracted from genesis extra_fields
            #[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
            #[serde(rename_all = "camelCase", deny_unknown_fields)]
            pub struct TempoGenesisInfo {
                /// The epoch length used by consensus.
                #[serde(skip_serializing_if = "Option::is_none")]
                epoch_length: Option<NonZeroU64>,
                /// Optional override for the general (non-payment) gas limit.
                #[serde(skip_serializing_if = "Option::is_none")]
                general_gas_limit: Option<u64>,
                /// Activation timestamp for the N1 NVNM fork.
                #[serde(skip_serializing_if = "Option::is_none")]
                n1_time: Option<u64>,
                /// Wallet NVNM's `claimFeeShares` pays the devshare share to. Claims already
                /// executed depend on it, so from N1 it is neither added nor edited: a fork
                /// names another.
                #[serde(skip_serializing_if = "Option::is_none")]
                pub fee_devshare: Option<Address>,
                /// Wallet the buyback share is paid to, as `fee_devshare`.
                #[serde(skip_serializing_if = "Option::is_none")]
                pub fee_buyback: Option<Address>,
                /// Base fee floor, in attodollars per gas, of the blocks before
                /// `base_fee_floor_until`: within [`BASE_FEE_FLOOR_BOUNDS`], and set with that time
                /// or not at all. Blocks already built were priced by it, so a running chain neither
                /// gains nor edits it; only its end may move, to an earlier time still ahead.
                #[serde(skip_serializing_if = "Option::is_none")]
                base_fee_floor: Option<u64>,
                /// Timestamp from which TIP-1067's base fee floor holds.
                #[serde(skip_serializing_if = "Option::is_none")]
                base_fee_floor_until: Option<u64>,
                $(
                    #[doc = concat!("Activation timestamp for the ", stringify!($variant), " hardfork.")]
                    #[serde(skip_serializing_if = "Option::is_none")]
                    [<$variant:lower _time>]: Option<u64>,
                )*
            }

            impl TempoGenesisInfo {
                /// Returns the activation timestamp for a given hardfork, or `None` if not scheduled.
                pub fn fork_time(&self, fork: TempoHardfork) -> Option<u64> {
                    match fork {
                        TempoHardfork::Genesis => Some(0),
                        $(TempoHardfork::$variant => self.[<$variant:lower _time>],)*
                        // Required because `TempoHardfork` is non-exhaustive across crates.
                        _ => None,
                    }
                }
            }
        }
    };
}

tempo_hardfork::tempo_post_genesis_hardforks!(tempo_genesis_info);

impl TempoGenesisInfo {
    /// Returns the activation timestamp for an NVNM fork, or `None` if not scheduled.
    fn nvnm_fork_time(&self, fork: NvnmHardfork) -> Option<u64> {
        macro_rules! nvnm_fork_time_match {
            ($($variant:ident),* $(,)?) => {
                paste::paste! {
                    match fork {
                        $(NvnmHardfork::$variant => self.[<$variant:lower _time>],)*
                        // `Baseline` is not scheduled, and the enum is non-exhaustive across
                        // crates, as in `fork_time`.
                        _ => None,
                    }
                }
            };
        }

        tempo_nvnm_hardfork::nvnm_post_genesis_hardforks!(nvnm_fork_time_match)
    }

    /// Extract Tempo genesis info from genesis extra_fields. They are consensus-critical yet
    /// outside the genesis hash, so a malformed value or an unknown key is an error, not a default.
    fn extract_from(genesis: &Genesis) -> Result<Self, serde_json::Error> {
        let info: Self = genesis.config.extra_fields.deserialize_as()?;
        let refused = match (info.base_fee_floor, info.base_fee_floor_until) {
            (Some(floor), Some(_)) if !BASE_FEE_FLOOR_BOUNDS.contains(&floor) => {
                alloc::format!("`baseFeeFloor` is not in {BASE_FEE_FLOOR_BOUNDS:?}")
            }
            (Some(_), None) | (None, Some(_)) => {
                "`baseFeeFloor` and `baseFeeFloorUntil` are set together".into()
            }
            _ => return Ok(info),
        };
        Err(<serde_json::Error as serde::de::Error>::custom(refused))
    }

    pub fn epoch_length(&self) -> Option<NonZeroU64> {
        self.epoch_length
    }

    pub fn general_gas_limit(&self) -> Option<u64> {
        self.general_gas_limit
    }
}

/// Tempo chain specification parser.
#[derive(Debug, Clone, Default)]
pub struct TempoChainSpecParser;

/// NVNM's chains by name; the first is the default.
pub const SUPPORTED_CHAINS: &[&str] = &["nvnm-testnet", "nvnm-canary", "nvnm-mainnet"];

/// Clap value parser for [`ChainSpec`]s.
///
/// The value parser matches either a known chain, the path
/// to a json file, or a json formatted string in-memory. The json needs to be a Genesis struct.
#[cfg(feature = "cli")]
pub fn chain_value_parser(s: &str) -> eyre::Result<Arc<TempoChainSpec>> {
    Ok(match s {
        "nvnm-testnet" => NVNM_TESTNET.clone(),
        "nvnm-canary" => NVNM_CANARY.clone(),
        "nvnm-mainnet" => NVNM_MAINNET.clone(),
        // Tempo's, unlisted: shadowfork names them.
        "mainnet" => PRESTO.clone(),
        "testnet" | "moderato" => MODERATO.clone(),
        "dev" => DEV.clone(),
        _ => TempoChainSpec::try_from_genesis(reth_cli::chainspec::parse_genesis(s)?)
            .map_err(|e| eyre::eyre!("invalid Tempo genesis config: {e}"))?
            .into(),
    })
}

#[cfg(feature = "cli")]
impl reth_cli::chainspec::ChainSpecParser for TempoChainSpecParser {
    type ChainSpec = TempoChainSpec;

    const SUPPORTED_CHAINS: &'static [&'static str] = SUPPORTED_CHAINS;

    fn parse(s: &str) -> eyre::Result<Arc<Self::ChainSpec>> {
        chain_value_parser(s)
    }
}

/// Resolve a [`TempoChainSpec`] from a chain id.
///
/// Returns `None` for unknown chain ids.
pub fn chainspec_from_chain_id(chain_id: u64) -> Option<Arc<TempoChainSpec>> {
    match chain_id {
        4217 => Some(PRESTO.clone()),
        42431 => Some(MODERATO.clone()),
        7872 => Some(NVNM_MAINNET.clone()),
        787222 => Some(NVNM_CANARY.clone()),
        787223 => Some(NVNM_TESTNET.clone()),
        _ => None,
    }
}

pub static MODERATO: LazyLock<Arc<TempoChainSpec>> = LazyLock::new(|| {
    let genesis: Genesis = serde_json::from_str(include_str!("./genesis/moderato.json"))
        .expect("`./genesis/moderato.json` must be present and deserializable");

    TempoChainSpec::from_genesis(genesis)
        .with_network_identity(NetworkIdentity::testnet())
        .with_default_follow_url("wss://rpc.moderato.tempo.xyz")
        .into()
});

pub static PRESTO: LazyLock<Arc<TempoChainSpec>> = LazyLock::new(|| {
    let genesis: Genesis = serde_json::from_str(include_str!("./genesis/presto.json"))
        .expect("`./genesis/presto.json` must be present and deserializable");

    TempoChainSpec::from_genesis(genesis)
        .with_network_identity(NetworkIdentity::mainnet())
        .with_default_follow_url("wss://rpc.mainnet.tempo.xyz")
        .into()
});

/// NVNM testnet, chain 787223, still on its genesis DKG identity.
pub static NVNM_TESTNET: LazyLock<Arc<TempoChainSpec>> = LazyLock::new(|| {
    let genesis: Genesis = serde_json::from_str(include_str!("./genesis/nvnm-testnet.json"))
        .expect("`./genesis/nvnm-testnet.json` must be present and deserializable");

    TempoChainSpec::from_genesis(genesis)
        .with_default_follow_url("wss://ws.nvnm.testnet.nvnmchain.io")
        .into()
});

/// NVNM canary, chain 787222, where a fork runs before it reaches the testnet.
pub static NVNM_CANARY: LazyLock<Arc<TempoChainSpec>> = LazyLock::new(|| {
    let genesis: Genesis = serde_json::from_str(include_str!("./genesis/nvnm-canary.json"))
        .expect("`./genesis/nvnm-canary.json` must be present and deserializable");

    TempoChainSpec::from_genesis(genesis)
        .with_default_follow_url("wss://ws.nvnm.canary.mantrachain.dev")
        .into()
});

/// NVNM mainnet, chain 7872.
pub static NVNM_MAINNET: LazyLock<Arc<TempoChainSpec>> = LazyLock::new(|| {
    let genesis: Genesis = serde_json::from_str(include_str!("./genesis/nvnm-mainnet.json"))
        .expect("`./genesis/nvnm-mainnet.json` must be present and deserializable");

    TempoChainSpec::from_genesis(genesis)
        .with_default_follow_url("wss://rpc.nvnm.mainnet.nvnmchain.io")
        .into()
});

/// Development chainspec with funded dev accounts and activated tempo hardforks
///
/// `cargo x generate-genesis -o dev.json --accounts 10 --no-dkg-in-genesis`
pub static DEV: LazyLock<Arc<TempoChainSpec>> = LazyLock::new(|| {
    let genesis: Genesis = serde_json::from_str(include_str!("./genesis/dev.json"))
        .expect("`./genesis/dev.json` must be present and deserializable");

    TempoChainSpec::from_genesis(genesis).into()
});

/// Tempo chain spec type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TempoChainSpec {
    /// [`ChainSpec`].
    pub inner: ChainSpec<TempoHeader>,
    pub info: TempoGenesisInfo,
    /// Consensus network identity derived from genesis
    pub network_identity: Option<NetworkIdentity>,
    /// Default RPC URL for following this chain.
    pub default_follow_url: Option<&'static str>,
}

impl TempoChainSpec {
    /// Returns the default RPC URL for following this chain.
    pub fn default_follow_url(&self) -> Option<&'static str> {
        self.default_follow_url
    }

    /// Returns the shared gas limit for the given timestamp and block gas limit.
    ///
    /// Prefer [`TempoConsensusSpec::shared_gas_limit_at`] when working with a generic Tempo
    /// chain specification.
    pub fn shared_gas_limit_at(&self, timestamp: u64, gas_limit: u64) -> u64 {
        TempoConsensusSpec::shared_gas_limit_at(self, timestamp, gas_limit)
    }

    /// Returns the general (non-payment) gas limit for the given timestamp and block.
    ///
    /// Prefer [`TempoConsensusSpec::general_gas_limit_at`] when working with a generic Tempo
    /// chain specification.
    pub fn general_gas_limit_at(
        &self,
        timestamp: u64,
        gas_limit: u64,
        shared_gas_limit: u64,
    ) -> u64 {
        TempoConsensusSpec::general_gas_limit_at(self, timestamp, gas_limit, shared_gas_limit)
    }

    /// [`Self::try_from_genesis`], panicking on its error: for a genesis already known to parse.
    pub fn from_genesis(genesis: Genesis) -> Self {
        Self::try_from_genesis(genesis).expect("genesis has invalid Tempo fields")
    }

    /// Converts the given [`Genesis`] into a [`TempoChainSpec`], or returns why its Tempo fields
    /// do not parse.
    pub fn try_from_genesis(genesis: Genesis) -> Result<Self, serde_json::Error> {
        // Extract Tempo genesis info from extra_fields
        let info = TempoGenesisInfo::extract_from(&genesis)?;

        // Create base chainspec from genesis (already has ordered Ethereum hardforks)
        let mut base_spec = ChainSpec::from_genesis(genesis);

        let tempo_forks = TempoHardfork::VARIANTS.iter().filter_map(|&fork| {
            info.fork_time(fork)
                .map(|time| (fork, ForkCondition::Timestamp(time)))
        });

        base_spec.hardforks.extend(tempo_forks);
        // `insert` keeps the list in time order, so fork id counts both lanes in turn.
        let nvnm_forks = NvnmHardfork::VARIANTS.iter().filter_map(|&fork| {
            info.nvnm_fork_time(fork)
                .map(|time| (fork, ForkCondition::Timestamp(time)))
        });
        base_spec.hardforks.extend(nvnm_forks);

        let inner = base_spec.map_header(|inner| TempoHeader {
            general_gas_limit: 0,
            timestamp_millis_part: inner.timestamp % 1000,
            shared_gas_limit: 0,
            consensus_context: None,
            inner,
        });

        // TODO(hamdi): Dev networks are allowed to have a non-dkg outcome in extra data. Update such
        // that we always require a valid dkg outcome, thus network identity for all networks
        let network_identity =
            NetworkIdentity::from_extra_data(inner.genesis_header().inner.extra_data.as_ref()).ok();

        Ok(Self {
            inner,
            info,
            network_identity,
            default_follow_url: None,
        })
    }

    /// Sets the compiled consensus network identity for this chain.
    pub fn with_network_identity(mut self, identity: NetworkIdentity) -> Self {
        self.network_identity = Some(identity);
        self
    }

    /// Sets the default follow URL for this chain spec.
    pub fn with_default_follow_url(mut self, url: &'static str) -> Self {
        self.default_follow_url = Some(url);
        self
    }

    /// Returns the moderato chainspec.
    pub fn moderato() -> Self {
        MODERATO.as_ref().clone()
    }

    /// Returns the mainnet chainspec.
    pub fn mainnet() -> Self {
        PRESTO.as_ref().clone()
    }

    /// Returns the NVNM fork active at `timestamp`: the latest one reached, else `Baseline`.
    pub fn nvnm_hardfork_at(&self, timestamp: u64) -> NvnmHardfork {
        NvnmHardfork::VARIANTS
            .iter()
            .rev()
            .copied()
            .find(|&fork| self.fork(fork).active_at_timestamp(timestamp))
            .unwrap_or_default()
    }

    /// Returns the base fee floor of a block at `timestamp`.
    pub fn base_fee_floor_at(&self, timestamp: u64) -> u64 {
        match (self.info.base_fee_floor, self.info.base_fee_floor_until) {
            (Some(floor), Some(until)) if timestamp < until => floor,
            _ => TEMPO_T7_BASE_FEE_FLOOR,
        }
    }
}

// Required by reth's e2e-test-utils for integration tests.
// The test utilities need to convert from standard ChainSpec to custom chain specs.
impl From<ChainSpec> for TempoChainSpec {
    fn from(spec: ChainSpec) -> Self {
        let inner = spec.map_header(|inner| TempoHeader {
            general_gas_limit: 0,
            timestamp_millis_part: inner.timestamp % 1000,
            shared_gas_limit: 0,
            consensus_context: None,
            inner,
        });

        let network_identity =
            NetworkIdentity::from_extra_data(inner.genesis_header().inner.extra_data.as_ref()).ok();

        Self {
            inner,
            info: TempoGenesisInfo::default(),
            network_identity,
            default_follow_url: None,
        }
    }
}

impl Hardforks for TempoChainSpec {
    fn fork<H: Hardfork>(&self, fork: H) -> ForkCondition {
        self.inner.fork(fork)
    }

    fn forks_iter(&self) -> impl Iterator<Item = (&dyn Hardfork, ForkCondition)> {
        self.inner.forks_iter()
    }

    fn fork_id(&self, head: &Head) -> ForkId {
        self.inner.fork_id(head)
    }

    fn latest_fork_id(&self) -> ForkId {
        self.inner.latest_fork_id()
    }

    fn fork_filter(&self, head: Head) -> ForkFilter {
        self.inner.fork_filter(head)
    }
}

impl EthChainSpec for TempoChainSpec {
    type Header = TempoHeader;

    fn chain(&self) -> Chain {
        self.inner.chain()
    }

    fn base_fee_params_at_timestamp(&self, timestamp: u64) -> BaseFeeParams {
        self.inner.base_fee_params_at_timestamp(timestamp)
    }

    fn blob_params_at_timestamp(&self, timestamp: u64) -> Option<BlobParams> {
        self.inner.blob_params_at_timestamp(timestamp)
    }

    fn deposit_contract(&self) -> Option<&DepositContract> {
        self.inner.deposit_contract()
    }

    fn genesis_hash(&self) -> B256 {
        self.inner.genesis_hash()
    }

    fn prune_delete_limit(&self) -> usize {
        self.inner.prune_delete_limit()
    }

    fn display_hardforks(&self) -> Box<dyn core::fmt::Display> {
        // filter only tempo hardforks
        let tempo_forks = self.inner.hardforks.forks_iter().filter(|(fork, _)| {
            !EthereumHardfork::VARIANTS
                .iter()
                .any(|h| h.name() == (*fork).name())
        });

        Box::new(DisplayHardforks::new(tempo_forks))
    }

    fn genesis_header(&self) -> &Self::Header {
        self.inner.genesis_header()
    }

    fn genesis(&self) -> &Genesis {
        self.inner.genesis()
    }

    fn bootnodes(&self) -> Option<Vec<NodeRecord>> {
        match self.inner.chain_id() {
            4217 => Some(presto_nodes()),
            42431 => Some(moderato_nodes()),
            787223 => Some(nvnm_testnet_nodes()),
            // `None` makes reth seed discovery with Ethereum mainnet's bootnodes.
            _ => Some(Vec::new()),
        }
    }

    fn final_paris_total_difficulty(&self) -> Option<U256> {
        self.inner.get_final_paris_total_difficulty()
    }

    fn next_block_base_fee(&self, parent: &TempoHeader, target_timestamp: u64) -> Option<u64> {
        let target_fork = self.tempo_hardfork_at(target_timestamp);

        if target_fork.is_t7() {
            let parent_base_fee = parent
                .inner
                .base_fee_per_gas
                .expect("tempo blocks are expected to have a base fee");
            // `tempo_t7_next_block_base_fee`, over this chain's floor.
            Some(
                TEMPO_T7_BASE_FEE_PARAMS
                    .next_block_base_fee(
                        parent.inner.gas_used,
                        TEMPO_T7_BASE_FEE_GAS_TARGET,
                        parent_base_fee,
                    )
                    .clamp(
                        self.base_fee_floor_at(target_timestamp),
                        TEMPO_T7_BASE_FEE_CAP,
                    ),
            )
        } else if target_fork.is_t1() {
            Some(TEMPO_T1_BASE_FEE)
        } else {
            Some(TEMPO_T0_BASE_FEE)
        }
    }
}

impl EthereumHardforks for TempoChainSpec {
    fn ethereum_fork_activation(&self, fork: EthereumHardfork) -> ForkCondition {
        self.inner.ethereum_fork_activation(fork)
    }
}

/// Generates the Tempo hardfork query trait for all post-Genesis hardforks.
macro_rules! tempo_hardforks_trait {
    ($($variant:ident),* $(,)?) => {
        /// Trait for querying Tempo-specific hardfork activations.
        pub trait TempoHardforks: EthereumHardforks {
            /// Retrieves activation condition for a Tempo-specific hardfork.
            fn tempo_fork_activation(&self, fork: TempoHardfork) -> ForkCondition;

            /// Retrieves the Tempo hardfork active at a given timestamp.
            fn tempo_hardfork_at(&self, timestamp: u64) -> TempoHardfork {
                for &fork in TempoHardfork::VARIANTS.iter().rev() {
                    if self
                        .tempo_fork_activation(fork)
                        .active_at_timestamp(timestamp)
                    {
                        return fork;
                    }
                }
                TempoHardfork::Genesis
            }

            paste::paste! {
                $(
                    #[doc = concat!("Returns true if ", stringify!($variant), " is active at the given timestamp.")]
                    fn [<is_ $variant:lower _active_at_timestamp>](&self, timestamp: u64) -> bool {
                        self.tempo_fork_activation(TempoHardfork::$variant)
                            .active_at_timestamp(timestamp)
                    }
                )*
            }

        }
    };
}

tempo_hardfork::tempo_post_genesis_hardforks!(tempo_hardforks_trait);

impl TempoHardforks for TempoChainSpec {
    fn tempo_fork_activation(&self, fork: TempoHardfork) -> ForkCondition {
        self.fork(fork)
    }
}

/// Chain-spec policy for Tempo consensus header gas limits.
///
/// The hardfork schedule determines the default Tempo L1 policy, while chains that reuse the
/// Tempo block format may define their own gas partitioning.
pub trait TempoConsensusSpec: EthChainSpec<Header = TempoHeader> + TempoHardforks {
    /// Returns the shared gas limit for the given timestamp and block gas limit.
    fn shared_gas_limit_at(&self, timestamp: u64, gas_limit: u64) -> u64;

    /// Returns the general (non-payment) gas limit for the given timestamp and gas limits.
    fn general_gas_limit_at(&self, timestamp: u64, gas_limit: u64, shared_gas_limit: u64) -> u64;
}

impl TempoConsensusSpec for TempoChainSpec {
    fn shared_gas_limit_at(&self, timestamp: u64, gas_limit: u64) -> u64 {
        self.tempo_hardfork_at(timestamp)
            .shared_gas_limit(gas_limit)
    }

    fn general_gas_limit_at(&self, timestamp: u64, gas_limit: u64, shared_gas_limit: u64) -> u64 {
        self.info
            .general_gas_limit()
            .or_else(|| self.tempo_hardfork_at(timestamp).general_gas_limit())
            .unwrap_or_else(|| (gas_limit - shared_gas_limit) / 2)
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        TempoHardfork,
        spec::{
            TEMPO_T1_BASE_FEE, TEMPO_T7_BASE_FEE_CAP, TEMPO_T7_BASE_FEE_FLOOR,
            TEMPO_T7_BASE_FEE_GAS_TARGET, TempoHardforks, tempo_t7_next_block_base_fee,
        },
    };
    use alloy_genesis::Genesis;
    use alloy_primitives::hex;
    use commonware_codec::Encode as _;
    use reth_chainspec::EthChainSpec;
    #[cfg(feature = "cli")]
    use reth_chainspec::{ForkCondition, Hardforks};
    #[cfg(feature = "cli")]
    use reth_cli::chainspec::ChainSpecParser as _;
    use tempo_nvnm_hardfork::NvnmHardfork;
    use tempo_primitives::Header;

    #[test]
    #[cfg(feature = "cli")]
    fn can_load_testnet() {
        let _ = super::TempoChainSpecParser::parse("testnet")
            .expect("the testnet chainspec must always be well formed");
    }

    #[test]
    #[cfg(feature = "cli")]
    fn can_load_dev() {
        let _ = super::TempoChainSpecParser::parse("dev")
            .expect("the dev chainspec must always be well formed");
    }

    #[test]
    #[cfg(feature = "cli")]
    fn dev_genesis_contains_eip2935_history_storage() {
        use alloy_eips::eip2935::{HISTORY_STORAGE_ADDRESS, HISTORY_STORAGE_CODE};

        let chainspec = super::TempoChainSpecParser::parse("dev")
            .expect("the dev chainspec must always be well formed");
        let history = chainspec
            .genesis()
            .alloc
            .get(&HISTORY_STORAGE_ADDRESS)
            .expect("dev genesis must install EIP-2935 history storage");

        assert_eq!(history.nonce, Some(1));
        assert_eq!(history.code.as_ref(), Some(&HISTORY_STORAGE_CODE));
    }

    #[test]
    #[cfg(feature = "cli")]
    fn test_tempo_chainspec_has_tempo_hardforks() {
        let chainspec = super::TempoChainSpecParser::parse("mainnet")
            .expect("the mainnet chainspec must always be well formed");

        // Genesis should be active at timestamp 0
        let activation = chainspec.tempo_fork_activation(TempoHardfork::Genesis);
        assert_eq!(activation, ForkCondition::Timestamp(0));

        // T0 should be active at timestamp 0
        let activation = chainspec.tempo_fork_activation(TempoHardfork::T0);
        assert_eq!(activation, ForkCondition::Timestamp(0));
    }

    #[test]
    #[cfg(feature = "cli")]
    fn test_tempo_chainspec_implements_tempo_hardforks_trait() {
        let chainspec = super::TempoChainSpecParser::parse("mainnet")
            .expect("the mainnet chainspec must always be well formed");

        // Should be able to query Tempo hardfork activation through trait
        let activation = chainspec.tempo_fork_activation(TempoHardfork::T0);
        assert_eq!(activation, ForkCondition::Timestamp(0));
    }

    #[test]
    fn network_identity_defaults_to_genesis_extra_data() {
        let genesis: alloy_genesis::Genesis =
            serde_json::from_str(include_str!("./genesis/presto.json"))
                .expect("the mainnet genesis must always be well formed");

        let chainspec = super::TempoChainSpec::from_genesis(genesis);
        let identity = chainspec
            .network_identity
            .expect("presto genesis contains a DKG outcome");

        assert_eq!(identity.from_epoch, 0);
        assert_eq!(
            identity.identity.encode().as_ref(),
            &hex!(
                "0xa217bb85001d4dcf8e5c50136f77af88cb2cab1857279b91c6240f41cca95c4f"
                "43f6dcab3e0dfb87dafb3ecbeb6251e90a5df2e6c47432482821cd8b84665ee4"
                "642589d2d9628a92b03e2bbfb00e006d038cd98def76d2a41b7c228c05f5a193"
            )
        );
    }

    #[test]
    #[cfg(feature = "cli")]
    fn named_network_identities_use_compiled_identities() {
        let moderato = super::TempoChainSpecParser::parse("testnet")
            .expect("the moderato chainspec must always be well formed");
        assert_eq!(
            moderato.network_identity,
            Some(super::NetworkIdentity::testnet())
        );

        assert_eq!(
            moderato.network_identity,
            Some(super::NetworkIdentity::testnet())
        );

        let presto = super::TempoChainSpecParser::parse("mainnet")
            .expect("the mainnet chainspec must always be well formed");
        assert_eq!(
            presto.network_identity,
            Some(super::NetworkIdentity::mainnet())
        );
    }

    #[test]
    fn network_identity_is_absent_without_genesis_dkg_outcome() {
        let genesis: alloy_genesis::Genesis = serde_json::from_value(serde_json::json!({
            "config": { "chainId": 1234 },
            "alloc": {}
        }))
        .unwrap();

        let chainspec = super::TempoChainSpec::from_genesis(genesis);
        assert!(chainspec.network_identity.is_none());
    }

    #[test]
    #[cfg(feature = "cli")]
    fn test_tempo_hardforks_in_inner_hardforks() {
        let chainspec = super::TempoChainSpecParser::parse("mainnet")
            .expect("the mainnet chainspec must always be well formed");

        // Tempo hardforks should be queryable from inner.hardforks via Hardforks trait
        let activation = chainspec.fork(TempoHardfork::T0);
        assert_eq!(activation, ForkCondition::Timestamp(0));

        // Verify Genesis appears in forks iterator
        let has_genesis = chainspec
            .forks_iter()
            .any(|(fork, _)| fork.name() == "Genesis");
        assert!(has_genesis, "Genesis hardfork should be in inner.hardforks");
    }

    #[test]
    fn test_try_from_genesis_refuses_unknown_and_malformed_fields() {
        let try_from = |config: serde_json::Value| {
            let genesis =
                serde_json::from_value(serde_json::json!({ "config": config, "alloc": {} }))
                    .unwrap();
            super::TempoChainSpec::try_from_genesis(genesis).map_err(|e| e.to_string())
        };

        // A misspelt key, or a fork this binary lacks, is not dropped.
        for key in ["epochLenght", "t99Time", "n99Time"] {
            let err = try_from(serde_json::json!({ "chainId": 1234, key: 5 })).unwrap_err();
            assert!(err.starts_with(&format!("unknown field `{key}`")), "{err}");
        }
        // A malformed value does not fall back to a default with every fork off.
        let err = try_from(serde_json::json!({ "chainId": 1234, "t12Time": "0" })).unwrap_err();
        assert!(err.starts_with("invalid type: string"), "{err}");
        assert!(try_from(serde_json::json!({ "chainId": 1234, "t12Time": null })).is_ok());
        for alone in ["baseFeeFloor", "baseFeeFloorUntil"] {
            assert_eq!(
                try_from(serde_json::json!({ "chainId": 1234, alone: 1 })).unwrap_err(),
                "`baseFeeFloor` and `baseFeeFloorUntil` are set together"
            );
        }
        let bounds = super::BASE_FEE_FLOOR_BOUNDS;
        for outside in [bounds.start() - 1, bounds.end() + 1] {
            let config = serde_json::json!({ "chainId": 1234, "baseFeeFloor": outside, "baseFeeFloorUntil": 1 });
            assert_eq!(
                try_from(config).unwrap_err(),
                format!("`baseFeeFloor` is not in {bounds:?}")
            );
        }
    }

    #[test]
    #[cfg(feature = "cli")]
    fn test_chain_parser_reports_an_invalid_genesis_config() {
        let genesis = r#"{ "config": { "chainId": 1234, "t99Time": 5 }, "alloc": {} }"#;
        let err = super::chain_value_parser(genesis).unwrap_err().to_string();
        assert!(
            err.starts_with("invalid Tempo genesis config: unknown field `t99Time`"),
            "{err}"
        );
    }

    #[test]
    fn test_from_genesis_with_hardforks_at_zero() {
        // Build genesis config with every post-Genesis fork at timestamp 0
        let mut config = serde_json::Map::new();
        config.insert("chainId".into(), 1234.into());
        for &fork in TempoHardfork::VARIANTS {
            if fork != TempoHardfork::Genesis {
                let key = format!("{}Time", fork.name().to_lowercase());
                config.insert(key, 0.into());
            }
        }
        let json = serde_json::json!({ "config": config, "alloc": {} });
        let genesis: Genesis = serde_json::from_value(json).unwrap();
        let chainspec = super::TempoChainSpec::from_genesis(genesis);

        // Every fork should be active at any timestamp
        for &fork in TempoHardfork::VARIANTS {
            assert!(
                chainspec.tempo_fork_activation(fork).active_at_timestamp(0),
                "{fork:?} should be active at timestamp 0"
            );
            assert!(
                chainspec
                    .tempo_fork_activation(fork)
                    .active_at_timestamp(1000),
                "{fork:?} should be active at timestamp 1000"
            );
        }

        // tempo_hardfork_at should return the latest fork
        let latest = *TempoHardfork::VARIANTS.last().unwrap();
        assert_eq!(chainspec.tempo_hardfork_at(0), latest);
        assert_eq!(chainspec.tempo_hardfork_at(1000), latest);
        assert_eq!(chainspec.tempo_hardfork_at(u64::MAX), latest);
    }

    #[test]
    fn test_nvnm_fork_times_schedule_the_lane() {
        let genesis = |config| {
            super::TempoChainSpec::from_genesis(
                serde_json::from_value(serde_json::json!({ "config": config, "alloc": {} }))
                    .unwrap(),
            )
        };

        let chainspec = genesis(serde_json::json!({ "chainId": 1234, "n1Time": 100 }));
        assert_eq!(chainspec.nvnm_hardfork_at(99), NvnmHardfork::Baseline);
        assert_eq!(chainspec.nvnm_hardfork_at(100), NvnmHardfork::N1);
        // `Baseline` is no fork, so `tempo_forkSchedule` does not list it.
        assert!(
            reth_chainspec::Hardforks::forks_iter(&chainspec)
                .all(|(fork, _)| fork.name() != NvnmHardfork::Baseline.name())
        );

        let chainspec = genesis(serde_json::json!({ "chainId": 1234 }));
        assert_eq!(chainspec.nvnm_hardfork_at(u64::MAX), NvnmHardfork::Baseline);
    }

    #[test]
    fn test_general_gas_limit_at_uses_genesis_override() {
        let genesis: alloy_genesis::Genesis = serde_json::from_value(serde_json::json!({
            "config": {
                "chainId": 1234,
                "t1Time": 0,
                "generalGasLimit": 123456789
            },
            "alloc": {}
        }))
        .unwrap();

        let chainspec = super::TempoChainSpec::from_genesis(genesis);

        assert_eq!(chainspec.info.general_gas_limit(), Some(123456789));
        assert_eq!(chainspec.general_gas_limit_at(0, 500_000_000, 0), 123456789);
    }

    fn header(timestamp: u64, base_fee: u64, gas_used: u64) -> super::TempoHeader {
        super::TempoHeader {
            inner: Header {
                timestamp,
                base_fee_per_gas: Some(base_fee),
                gas_used,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn chainspec_with_t7_at(t7_time: u64) -> super::TempoChainSpec {
        let genesis = serde_json::json!({
            "config": {
                "chainId": 99999,
                "homesteadBlock": 0,
                "daoForkSupport": false,
                "eip150Block": 0,
                "eip155Block": 0,
                "eip158Block": 0,
                "byzantiumBlock": 0,
                "constantinopleBlock": 0,
                "petersburgBlock": 0,
                "istanbulBlock": 0,
                "berlinBlock": 0,
                "londonBlock": 0,
                "mergeNetsplitBlock": 0,
                "shanghaiTime": 0,
                "cancunTime": 0,
                "pragueTime": 0,
                "osakaTime": 0,
                "terminalTotalDifficulty": 0,
                "terminalTotalDifficultyPassed": true,
                "t0Time": 0,
                "t1Time": 0,
                "t7Time": t7_time
            },
            "nonce": "0x42",
            "timestamp": "0x0",
            "extraData": "0x",
            "gasLimit": "0x1dcd6500",
            "difficulty": "0x0",
            "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "coinbase": "0x0000000000000000000000000000000000000000",
            "alloc": {}
        });
        let genesis: alloy_genesis::Genesis = serde_json::from_value(genesis).unwrap();
        super::TempoChainSpec::from_genesis(genesis)
    }

    #[test]
    fn next_block_base_fee_fixed_before_t7() {
        let chainspec = chainspec_with_t7_at(10);
        let parent = header(8, TEMPO_T1_BASE_FEE / 2, 0);

        assert_eq!(
            chainspec.next_block_base_fee(&parent, 9),
            Some(TEMPO_T1_BASE_FEE)
        );
    }

    #[test]
    fn next_block_base_fee_seeds_cap_on_t7_activation() {
        let chainspec = chainspec_with_t7_at(10);
        let parent = header(9, TEMPO_T1_BASE_FEE, 0);

        assert_eq!(
            chainspec.next_block_base_fee(&parent, 10),
            Some(TEMPO_T7_BASE_FEE_CAP)
        );
    }

    #[test]
    fn next_block_base_fee_adjusts_after_t7_activation() {
        let chainspec = chainspec_with_t7_at(10);
        let parent = header(10, TEMPO_T7_BASE_FEE_CAP, 0);

        assert_eq!(
            chainspec.next_block_base_fee(&parent, 11),
            Some(TEMPO_T7_BASE_FEE_CAP * 7 / 8)
        );
    }

    #[test]
    fn next_block_base_fee_uses_parent_gas_used_after_t7_activation() {
        let chainspec = chainspec_with_t7_at(10);
        let parent = header(10, TEMPO_T7_BASE_FEE_FLOOR, 30_000_000);

        assert_eq!(
            chainspec.next_block_base_fee(&parent, 11),
            Some(750_000_000)
        );
    }

    #[test]
    fn next_block_base_fee_is_tip_1067s_without_a_genesis_floor() {
        let chainspec = chainspec_with_t7_at(0);
        let fees = [
            TEMPO_T7_BASE_FEE_FLOOR,
            TEMPO_T7_BASE_FEE_FLOOR + 1,
            TEMPO_T7_BASE_FEE_CAP / 2,
            TEMPO_T7_BASE_FEE_CAP,
        ];
        for base_fee in fees {
            for gas_used in [0, TEMPO_T7_BASE_FEE_GAS_TARGET, 30_000_000, 500_000_000] {
                assert_eq!(
                    chainspec.next_block_base_fee(&header(1, base_fee, gas_used), 2),
                    Some(tempo_t7_next_block_base_fee(base_fee, gas_used)),
                    "{base_fee} {gas_used}"
                );
            }
        }
    }

    #[test]
    fn next_block_base_fee_holds_the_genesis_floor_until_its_end() {
        let floor = TEMPO_T7_BASE_FEE_FLOOR / 6;
        let genesis = serde_json::from_value(serde_json::json!({
            "config": { "chainId": 1234, "t7Time": 0, "baseFeeFloor": floor, "baseFeeFloorUntil": 100 },
            "alloc": {}
        }))
        .unwrap();
        let chainspec = super::TempoChainSpec::from_genesis(genesis);
        assert_eq!(chainspec.base_fee_floor_at(99), floor);
        assert_eq!(chainspec.base_fee_floor_at(100), TEMPO_T7_BASE_FEE_FLOOR);

        // An empty block still lowers the fee under TIP-1067's floor, down to the genesis one.
        assert_eq!(
            chainspec.next_block_base_fee(&header(98, TEMPO_T7_BASE_FEE_FLOOR, 0), 99),
            Some(TEMPO_T7_BASE_FEE_FLOOR * 7 / 8)
        );
        let parent = header(98, floor, 0);
        assert_eq!(chainspec.next_block_base_fee(&parent, 99), Some(floor));
        // The block at `baseFeeFloorUntil` is back on TIP-1067's floor in one step.
        assert_eq!(
            chainspec.next_block_base_fee(&parent, 100),
            Some(TEMPO_T7_BASE_FEE_FLOOR)
        );
    }

    #[cfg(feature = "cli")]
    mod tempo_hardfork_at {
        use super::*;

        #[test]
        fn builtin_schedules_match_hardfork_constants() {
            let mainnet = super::super::TempoChainSpecParser::parse("mainnet")
                .expect("the mainnet chainspec must always be well formed");
            let moderato = super::super::TempoChainSpecParser::parse("moderato")
                .expect("the moderato chainspec must always be well formed");

            for &fork in TempoHardfork::VARIANTS {
                assert_eq!(
                    mainnet.info.fork_time(fork),
                    fork.mainnet_activation_timestamp(),
                    "mainnet {fork} activation mismatch"
                );
                assert_eq!(
                    moderato.info.fork_time(fork),
                    fork.moderato_activation_timestamp(),
                    "moderato {fork} activation mismatch"
                );
            }
        }

        #[test]
        fn mainnet() {
            let cs = super::super::TempoChainSpecParser::parse("mainnet")
                .expect("the mainnet chainspec must always be well formed");

            // Before T1 activation (1770908400 = Feb 12th 2026 16:00 CET)
            assert_eq!(cs.tempo_hardfork_at(0), TempoHardfork::T0);
            assert_eq!(cs.tempo_hardfork_at(1000), TempoHardfork::T0);
            assert_eq!(cs.tempo_hardfork_at(1770908399), TempoHardfork::T0);

            // At and after T1/T1A activation (both activate at 1770908400)
            assert!(cs.is_t1_active_at_timestamp(1770908400));
            assert!(cs.is_t1a_active_at_timestamp(1770908400));
            assert_eq!(cs.tempo_hardfork_at(1770908400), TempoHardfork::T1A);
            assert_eq!(cs.tempo_hardfork_at(1770908401), TempoHardfork::T1A);

            // Before T1B activation (1771858800 = Feb 23rd 2026 16:00 CET)
            assert!(!cs.is_t1b_active_at_timestamp(1771858799));
            assert_eq!(cs.tempo_hardfork_at(1771858799), TempoHardfork::T1A);

            // At and after T1B activation
            assert!(cs.is_t1b_active_at_timestamp(1771858800));
            assert_eq!(cs.tempo_hardfork_at(1771858800), TempoHardfork::T1B);

            // Before T1C activation (1773327600 = Mar 12th 2026 16:00 CET)
            assert!(!cs.is_t1c_active_at_timestamp(1773327599));
            assert_eq!(cs.tempo_hardfork_at(1773327599), TempoHardfork::T1B);

            // At and after T1C activation
            assert!(cs.is_t1c_active_at_timestamp(1773327600));
            assert_eq!(cs.tempo_hardfork_at(1773327600), TempoHardfork::T1C);

            // Before T2 activation (1774965600 = Mar 31st 2026 16:00 CEST)
            assert!(!cs.is_t2_active_at_timestamp(1774965599));
            assert_eq!(cs.tempo_hardfork_at(1774965599), TempoHardfork::T1C);

            // At and after T2 activation
            assert!(cs.is_t2_active_at_timestamp(1774965600));
            assert_eq!(cs.tempo_hardfork_at(1774965600), TempoHardfork::T2);

            // Before T3 activation (1777298400 = Apr 27th 2026 16:00 CEST)
            assert!(!cs.is_t3_active_at_timestamp(1777298399));
            assert_eq!(cs.tempo_hardfork_at(1777298399), TempoHardfork::T2);

            // At and after T3 activation
            assert!(cs.is_t3_active_at_timestamp(1777298400));
            assert_eq!(cs.tempo_hardfork_at(1777298400), TempoHardfork::T3);

            // Before T4 activation (1779112800 = May 18th 2026 16:00 CEST)
            assert!(!cs.is_t4_active_at_timestamp(1779112799));
            assert_eq!(cs.tempo_hardfork_at(1779112799), TempoHardfork::T3);

            // At and after T4 activation
            assert!(cs.is_t4_active_at_timestamp(1779112800));
            assert_eq!(cs.tempo_hardfork_at(1779112800), TempoHardfork::T4);

            // Before T5 activation (1781013600 = Jun 9th 2026 16:00 CEST)
            assert!(!cs.is_t5_active_at_timestamp(1781013599));
            assert_eq!(cs.tempo_hardfork_at(1781013599), TempoHardfork::T4);

            // At and after T5 activation
            assert!(cs.is_t5_active_at_timestamp(1781013600));
            assert_eq!(cs.tempo_hardfork_at(1781013600), TempoHardfork::T5);
            assert!(!cs.is_t6_active_at_timestamp(1781013600));

            // Before T6 activation (1782223200 = Jun 23rd 2026 16:00 CEST)
            assert!(!cs.is_t6_active_at_timestamp(1782223199));
            assert_eq!(cs.tempo_hardfork_at(1782223199), TempoHardfork::T5);

            // At and after T6 activation
            assert!(cs.is_t6_active_at_timestamp(1782223200));
            assert_eq!(cs.tempo_hardfork_at(1782223200), TempoHardfork::T6);

            // Before T7 activation (1783605600 = Jul 9th 2026 16:00 CEST)
            assert!(!cs.is_t7_active_at_timestamp(1783605599));
            assert_eq!(cs.tempo_hardfork_at(1783605599), TempoHardfork::T6);

            // At and after T7 activation
            assert!(cs.is_t7_active_at_timestamp(1783605600));
            assert_eq!(cs.tempo_hardfork_at(1783605600), TempoHardfork::T7);

            // Before T8 activation (1785420000 = Jul 30th 2026 16:00 CEST)
            assert!(!cs.is_t8_active_at_timestamp(1785419999));
            assert_eq!(cs.tempo_hardfork_at(1785419999), TempoHardfork::T7);

            // At and after T8 activation
            assert!(cs.is_t8_active_at_timestamp(1785420000));
            assert_eq!(cs.tempo_hardfork_at(1785420000), TempoHardfork::T8);
            // Before T9 activation (1786024800 = Aug 6th 2026 16:00 CEST)
            assert!(!cs.is_t9_active_at_timestamp(1786024799));
            assert_eq!(cs.tempo_hardfork_at(1786024799), TempoHardfork::T8);

            // At and after T9 activation
            assert!(cs.is_t9_active_at_timestamp(1786024800));
            assert_eq!(cs.tempo_hardfork_at(1786024800), TempoHardfork::T9);
            // Before T10 activation (1787320800 = Aug 21st 2026 16:00 CEST)
            assert!(!cs.is_t10_active_at_timestamp(1787320799));
            assert_eq!(cs.tempo_hardfork_at(1787320799), TempoHardfork::T9);

            // At and after T10 activation
            assert!(cs.is_t10_active_at_timestamp(1787320800));
            assert_eq!(cs.tempo_hardfork_at(1787320800), TempoHardfork::T10);
            // Before T11 activation (1789048800 = Sep 10th 2026 16:00 CEST)
            assert!(!cs.is_t11_active_at_timestamp(1789048799));
            assert_eq!(cs.tempo_hardfork_at(1789048799), TempoHardfork::T10);

            // At and after T11 activation
            assert!(cs.is_t11_active_at_timestamp(1789048800));
            assert_eq!(cs.tempo_hardfork_at(1789048800), TempoHardfork::T11);

            // Before T12 activation (1791900000 = Oct 13th 2026 16:00 CEST)
            assert!(!cs.is_t12_active_at_timestamp(1791899999));
            assert_eq!(cs.tempo_hardfork_at(1791899999), TempoHardfork::T11);

            // At and after T12 activation
            assert!(cs.is_t12_active_at_timestamp(1791900000));
            assert_eq!(cs.tempo_hardfork_at(1791900000), TempoHardfork::T12);
            assert_eq!(cs.tempo_hardfork_at(1791900001), TempoHardfork::T12);

            // Before T13 activation (1793718000 = Nov 3rd 2026 16:00 CET)
            assert!(!cs.is_t13_active_at_timestamp(1793717999));
            assert_eq!(cs.tempo_hardfork_at(1793717999), TempoHardfork::T12);

            // At and after T13 activation
            assert!(cs.is_t13_active_at_timestamp(1793718000));
            assert_eq!(cs.tempo_hardfork_at(1793718000), TempoHardfork::T13);
            assert_eq!(cs.tempo_hardfork_at(1793718001), TempoHardfork::T13);
            assert!(!cs.is_t14_active_at_timestamp(u64::MAX));
            assert!(!cs.is_t15_active_at_timestamp(u64::MAX));
            assert_eq!(cs.tempo_hardfork_at(u64::MAX), TempoHardfork::T13);
        }

        #[test]
        fn moderato() {
            let cs = super::super::TempoChainSpecParser::parse("moderato")
                .expect("the moderato chainspec must always be well formed");

            // Before T0/T1 activation (1770303600 = Feb 5th 2026 16:00 CET)
            assert_eq!(cs.tempo_hardfork_at(0), TempoHardfork::Genesis);
            assert_eq!(cs.tempo_hardfork_at(1770303599), TempoHardfork::Genesis);

            // At and after T0/T1 activation
            assert_eq!(cs.tempo_hardfork_at(1770303600), TempoHardfork::T1);
            assert_eq!(cs.tempo_hardfork_at(1770303601), TempoHardfork::T1);

            // Before T1A/T1B activation (1771858800 = Feb 23rd 2026 16:00 CET)
            assert_eq!(cs.tempo_hardfork_at(1771858799), TempoHardfork::T1);

            // At and after T1A/T1B activation (both activate at 1771858800)
            assert!(cs.is_t1a_active_at_timestamp(1771858800));
            assert!(cs.is_t1b_active_at_timestamp(1771858800));
            assert_eq!(cs.tempo_hardfork_at(1771858800), TempoHardfork::T1B);

            // Before T1C activation (1773068400 = Mar 9th 2026 16:00 CET)
            assert!(!cs.is_t1c_active_at_timestamp(1773068399));
            assert_eq!(cs.tempo_hardfork_at(1773068399), TempoHardfork::T1B);

            // At and after T1C activation
            assert!(cs.is_t1c_active_at_timestamp(1773068400));
            assert_eq!(cs.tempo_hardfork_at(1773068400), TempoHardfork::T1C);

            // Before T2 activation (1774537200 = Mar 26th 2026 16:00 CET)
            assert!(!cs.is_t2_active_at_timestamp(1774537199));
            assert_eq!(cs.tempo_hardfork_at(1774537199), TempoHardfork::T1C);

            // At and after T2 activation
            assert!(cs.is_t2_active_at_timestamp(1774537200));
            assert_eq!(cs.tempo_hardfork_at(1774537200), TempoHardfork::T2);

            // Before T3 activation (1776780000 = Apr 21st 2026 16:00 CEST)
            assert!(!cs.is_t3_active_at_timestamp(1776779999));
            assert_eq!(cs.tempo_hardfork_at(1776779999), TempoHardfork::T2);

            // At and after T3 activation
            assert!(cs.is_t3_active_at_timestamp(1776780000));
            assert_eq!(cs.tempo_hardfork_at(1776780000), TempoHardfork::T3);

            // Before T4 activation (1778767200 = May 14th 2026 16:00 CEST)
            assert!(!cs.is_t4_active_at_timestamp(1778767199));
            assert_eq!(cs.tempo_hardfork_at(1778767199), TempoHardfork::T3);

            // At and after T4 activation
            assert!(cs.is_t4_active_at_timestamp(1778767200));
            assert_eq!(cs.tempo_hardfork_at(1778767200), TempoHardfork::T4);

            // Before T5 activation (1780495200 = Jun 3rd 2026 16:00 CEST)
            assert!(!cs.is_t5_active_at_timestamp(1780495199));
            assert_eq!(cs.tempo_hardfork_at(1780495199), TempoHardfork::T4);

            // At and after T5 activation
            assert!(cs.is_t5_active_at_timestamp(1780495200));
            assert_eq!(cs.tempo_hardfork_at(1780495200), TempoHardfork::T5);
            assert!(!cs.is_t6_active_at_timestamp(1780495200));

            // Before T6 activation (1781791200 = Jun 18th 2026 16:00 CEST)
            assert!(!cs.is_t6_active_at_timestamp(1781791199));
            assert_eq!(cs.tempo_hardfork_at(1781791199), TempoHardfork::T5);

            // At and after T6 activation
            assert!(cs.is_t6_active_at_timestamp(1781791200));
            assert_eq!(cs.tempo_hardfork_at(1781791200), TempoHardfork::T6);

            // Before T7 activation (1783000800 = Jul 2nd 2026 16:00 CEST)
            assert!(!cs.is_t7_active_at_timestamp(1783000799));
            assert_eq!(cs.tempo_hardfork_at(1783000799), TempoHardfork::T6);

            // At and after T7 activation
            assert!(cs.is_t7_active_at_timestamp(1783000800));
            assert_eq!(cs.tempo_hardfork_at(1783000800), TempoHardfork::T7);

            // Before T8 activation (1785160800 = Jul 27th 2026 16:00 CEST)
            assert!(!cs.is_t8_active_at_timestamp(1785160799));
            assert_eq!(cs.tempo_hardfork_at(1785160799), TempoHardfork::T7);

            // At and after T8 activation
            assert!(cs.is_t8_active_at_timestamp(1785160800));
            assert_eq!(cs.tempo_hardfork_at(1785160800), TempoHardfork::T8);
            // Before T9 activation (1785938400 = Aug 5th 2026 16:00 CEST)
            assert!(!cs.is_t9_active_at_timestamp(1785938399));
            assert_eq!(cs.tempo_hardfork_at(1785938399), TempoHardfork::T8);

            // At and after T9 activation
            assert!(cs.is_t9_active_at_timestamp(1785938400));
            assert_eq!(cs.tempo_hardfork_at(1785938400), TempoHardfork::T9);
            // Before T10 activation (1787234400 = Aug 20th 2026 16:00 CEST)
            assert!(!cs.is_t10_active_at_timestamp(1787234399));
            assert_eq!(cs.tempo_hardfork_at(1787234399), TempoHardfork::T9);

            // At and after T10 activation
            assert!(cs.is_t10_active_at_timestamp(1787234400));
            assert_eq!(cs.tempo_hardfork_at(1787234400), TempoHardfork::T10);
            // Before T11 activation (1788962400 = Sep 9th 2026 16:00 CEST)
            assert!(!cs.is_t11_active_at_timestamp(1788962399));
            assert_eq!(cs.tempo_hardfork_at(1788962399), TempoHardfork::T10);

            // At and after T11 activation
            assert!(cs.is_t11_active_at_timestamp(1788962400));
            assert_eq!(cs.tempo_hardfork_at(1788962400), TempoHardfork::T11);

            // Before T12 activation (1791468000 = Oct 8th 2026 16:00 CEST)
            assert!(!cs.is_t12_active_at_timestamp(1791467999));
            assert_eq!(cs.tempo_hardfork_at(1791467999), TempoHardfork::T11);

            // At and after T12 activation
            assert!(cs.is_t12_active_at_timestamp(1791468000));
            assert_eq!(cs.tempo_hardfork_at(1791468000), TempoHardfork::T12);
            assert_eq!(cs.tempo_hardfork_at(1791468001), TempoHardfork::T12);

            // Before T13 activation (1793286000 = Oct 29th 2026 16:00 CET)
            assert!(!cs.is_t13_active_at_timestamp(1793285999));
            assert_eq!(cs.tempo_hardfork_at(1793285999), TempoHardfork::T12);

            // At and after T13 activation
            assert!(cs.is_t13_active_at_timestamp(1793286000));
            assert_eq!(cs.tempo_hardfork_at(1793286000), TempoHardfork::T13);
            assert_eq!(cs.tempo_hardfork_at(1793286001), TempoHardfork::T13);
            assert!(!cs.is_t14_active_at_timestamp(u64::MAX));
            assert!(!cs.is_t15_active_at_timestamp(u64::MAX));
            assert_eq!(cs.tempo_hardfork_at(u64::MAX), TempoHardfork::T13);
        }

        #[test]
        fn testnet() {
            let cs = super::super::TempoChainSpecParser::parse("testnet")
                .expect("the testnet chainspec must always be well formed");

            // "testnet" is an alias for moderato
            let moderato = super::super::TempoChainSpecParser::parse("moderato")
                .expect("the moderato chainspec must always be well formed");
            assert_eq!(cs.inner.chain(), moderato.inner.chain());
        }
    }

    #[test]
    #[cfg(feature = "cli")]
    #[allow(clippy::expect_fun_call)]
    fn chainspec_from_chain_id_roundtrips_supported_chains() {
        use reth_chainspec::EthChainSpec;

        for &name in super::SUPPORTED_CHAINS {
            let spec =
                super::chain_value_parser(name).expect(&format!("failed to parse chain `{name}`"));

            let resolved = super::chainspec_from_chain_id(spec.chain_id())
                .expect(&format!("failed to parse chain `{name}`"));

            assert_eq!(spec.chain(), resolved.chain(), "chain mismatch for {name}");
        }
    }

    #[test]
    fn bootnodes_are_never_none() {
        assert!(!super::PRESTO.bootnodes().unwrap().is_empty());
        assert!(!super::MODERATO.bootnodes().unwrap().is_empty());
        assert_eq!(super::DEV.bootnodes(), Some(Vec::new()));

        // Even an id reth knows (Ethereum mainnet) gets none of reth's lists.
        let genesis: alloy_genesis::Genesis = serde_json::from_value(serde_json::json!({
            "config": { "chainId": 1 },
            "alloc": {}
        }))
        .unwrap();
        let ethereum = super::TempoChainSpec::from_genesis(genesis);
        assert_eq!(ethereum.bootnodes(), Some(Vec::new()));
    }

    /// Block 0 and config as the live nodes report them (`debug_chainConfig`), plus the T12 this
    /// release schedules: canary on 2026-10-23 08:00 UTC, the testnet five days later, mainnet from
    /// genesis.
    #[test]
    fn nvnm_chains_match_the_live_networks() {
        use alloy_primitives::b256;

        for (spec, id, genesis, t12, follow, lane) in [
            (
                &*super::NVNM_CANARY,
                787222,
                b256!("e9a16cac769c304d46a79a927a6b500747550c44b7132dffb1285a6a5b6b53d3"),
                1_792_742_400,
                Some("wss://ws.nvnm.canary.mantrachain.dev"),
                NvnmHardfork::N1,
            ),
            (
                &*super::NVNM_TESTNET,
                787223,
                b256!("e7d038a8f33908410c933e666ec7f3bef752ea91929ebbacf31348348a51e300"),
                1_793_260_800,
                Some("wss://ws.nvnm.testnet.nvnmchain.io"),
                NvnmHardfork::N1,
            ),
            (
                &*super::NVNM_MAINNET,
                7872,
                b256!("9e75f64c317cb551ab22c9c62c5cb52d900cf4fa63940f9e48fa106fbf95945c"),
                0,
                Some("wss://rpc.nvnm.mainnet.nvnmchain.io"),
                // No fee split until a release schedules N1.
                NvnmHardfork::Baseline,
            ),
        ] {
            assert_eq!(spec.chain().id(), id);
            assert_eq!(spec.genesis_hash(), genesis, "{id}");
            assert_eq!(
                spec.info.epoch_length().map(|n| n.get()),
                Some(21_600),
                "{id}"
            );
            assert_eq!(spec.info.fork_time(TempoHardfork::T11), Some(0), "{id}");
            assert_eq!(spec.info.fork_time(TempoHardfork::T12), Some(t12), "{id}");
            assert_eq!(spec.info.fork_time(TempoHardfork::T13), None, "{id}");
            assert_eq!(spec.nvnm_hardfork_at(u64::MAX), lane, "{id}");
            assert!(spec.network_identity.is_some(), "{id}");
            assert_eq!(spec.default_follow_url(), follow, "{id}");
        }
    }
}
