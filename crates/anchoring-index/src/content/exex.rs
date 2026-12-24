//! The Execution Extension that fills the index from the contract's logs.

use std::sync::Arc;

use alloy_consensus::{BlockHeader as _, TxReceipt};
use alloy_primitives::{Address, Log, U256};
use futures::StreamExt as _;
use reth_ethereum::exex::{ExExContext, ExExEvent};
use reth_node_api::{FullNodeComponents, NodeTypes};
use reth_storage_api::{BlockNumReader, HeaderProvider, ReceiptProvider, StateProviderFactory};
use tempo_primitives::TempoPrimitives;
use tracing::{info, warn};

use super::{Store, precompile};
use crate::state::{Storage, Words as _};

/// `_compactSince` in the contract's `layout/anchoring.json`: the block of the first
/// `setCompact`, zero while no registry is compact.
const COMPACT_SINCE: U256 = U256::from_limbs([14, 0, 0, 0]);

/// Read the receipts of the blocks past the index's tip. The node is asked for them rather than
/// a notification, so one path serves the first backfill, a restart, a new block and a gap.
fn catch_up<Provider>(provider: &Provider, store: &mut Store, contract: Address) -> eyre::Result<()>
where
    Provider: BlockNumReader
        + HeaderProvider
        + ReceiptProvider<Receipt: TxReceipt<Log = Log>>
        + StateProviderFactory,
{
    let best = provider.best_block_number()?;
    let tip = match store.reader().tip()? {
        Some(tip) => tip,
        None => {
            // No block before the first `setCompact` has a record, and none has while there is
            // none.
            let since = Storage::new(&*provider.latest()?, contract).word(COMPACT_SINCE)?;
            let before = since.saturating_to::<u64>().checked_sub(1).unwrap_or(best);
            store.insert(before, 0, [].iter())?;
            before
        }
    };
    for number in tip + 1..=best {
        let receipts = provider.receipts_by_block(number.into())?.ok_or_else(|| {
            eyre::eyre!("block {number} has no receipts: the index cannot start past pruned ones")
        })?;
        let header = provider
            .header_by_number(number)?
            .ok_or_else(|| eyre::eyre!("block {number} has no header"))?;
        let logs = receipts
            .iter()
            .flat_map(|receipt| receipt.logs())
            .filter(|log| log.address == contract);
        store.insert(number, header.timestamp(), logs)?;
    }
    Ok(())
}

/// Run the index until the node shuts down, answering calls from it once it has caught up.
pub async fn run<Node>(
    mut ctx: ExExContext<Node>,
    mut store: Store,
    contract: Address,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = TempoPrimitives>>,
{
    catch_up(ctx.provider(), &mut store, contract)?;
    info!(target: "tempo::anchoring_index", tip = ?store.reader().tip()?, "anchoring content index caught up with the chain");
    let provider = ctx.provider().clone();
    let head = move || Ok(provider.best_block_number()?);
    precompile::serve(store.reader(), contract, Arc::new(head))?;

    while let Some(notification) = ctx.notifications.next().await {
        let notification = notification?;
        // A node that follows finalized blocks sees no revert, so one is worth a rebuild, not
        // code to undo it.
        let cleared = match notification.reverted_chain() {
            Some(_) => store.clear(),
            None => Ok(()),
        };
        // The next block starts from the same tip, so this costs freshness, not rows.
        if let Err(error) = cleared.and_then(|()| catch_up(ctx.provider(), &mut store, contract)) {
            warn!(target: "tempo::anchoring_index", %error, "anchoring content index did not follow this block");
            continue;
        }

        if let Some(committed) = notification.committed_chain() {
            ctx.events
                .send(ExExEvent::FinishedHeight(committed.tip().num_hash()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use alloy_consensus::Header;
    use alloy_primitives::B256;
    use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
    use tempo_primitives::{TempoHeader, TempoReceipt, TempoTxType};

    use super::{super::store::tests::record, *};

    /// Add `blocks`. With `receipts`, each has a record of registry 2, whose id is the block's
    /// number.
    fn extend(provider: &MockEthProvider<TempoPrimitives>, blocks: Range<u64>, receipts: bool) {
        for number in blocks {
            let inner = Header {
                number,
                ..Default::default()
            };
            let header = TempoHeader {
                inner,
                ..Default::default()
            };
            provider.add_header(B256::from(U256::from(number)), header);
            if receipts {
                let receipt = TempoReceipt {
                    tx_type: TempoTxType::Legacy,
                    success: true,
                    cumulative_gas_used: 0,
                    logs: vec![record(2, number, 1, "1 C.C.A. 326")],
                };
                provider.add_receipts(number, vec![receipt]);
            }
        }
    }

    /// Index a chain of ten blocks, without receipts before block `pruned`, whose first
    /// `setCompact` was in block `since`.
    fn index(
        since: u64,
        pruned: u64,
    ) -> eyre::Result<(MockEthProvider<TempoPrimitives>, Store, tempfile::TempDir)> {
        let word = (COMPACT_SINCE.into(), U256::from(since));
        let provider = MockEthProvider::new();
        provider.add_account(
            Address::ZERO,
            ExtendedAccount::new(0, U256::ZERO).extend_storage([word]),
        );
        extend(&provider, 0..pruned, false);
        extend(&provider, pruned..10, true);

        let dir = tempfile::tempdir()?;
        let mut store = Store::open(dir.path(), 7872, Address::ZERO)?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        Ok((provider, store, dir))
    }

    #[test]
    fn an_index_starts_at_the_first_set_compact() -> eyre::Result<()> {
        let (_, store, _dir) = index(5, 5)?;
        let reader = store.reader();
        assert_eq!(reader.tip()?, Some(9));
        assert!(reader.version(2, 5, 1)?.is_some());

        let error = index(5, 6).unwrap_err().to_string();
        assert!(error.starts_with("block 5 has no receipts"), "{error}");
        Ok(())
    }

    #[test]
    fn an_index_starts_at_the_head_while_no_registry_is_compact() -> eyre::Result<()> {
        let (provider, mut store, _dir) = index(0, 10)?;
        assert_eq!(store.reader().tip()?, Some(9));

        extend(&provider, 10..11, true);
        catch_up(&provider, &mut store, Address::ZERO)?;
        assert_eq!(store.reader().tip()?, Some(10));
        assert!(store.reader().version(2, 10, 1)?.is_some());
        Ok(())
    }
}
