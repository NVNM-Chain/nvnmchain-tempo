//! The Execution Extension that fills the index from the contract's logs.

use alloy_consensus::{BlockHeader as _, TxReceipt};
use alloy_primitives::{Address, Log};
use futures::StreamExt as _;
use reth_ethereum::exex::{ExExContext, ExExEvent};
use reth_node_api::{FullNodeComponents, NodeTypes};
use reth_storage_api::{BlockNumReader, HeaderProvider, ReceiptProvider, StateProviderFactory};
use tempo_primitives::TempoPrimitives;
use tracing::info;

use super::{Store, leaf::leaves, query::tree};
use crate::state::Storage;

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
            // No block before the first leaf has anything to index, and none has while there is
            // no leaf.
            let (_, since) = tree(&Storage::new(&*provider.latest()?, contract))?;
            let before = since.checked_sub(1).unwrap_or(best);
            store.append(before, vec![])?;
            before
        }
    };
    for number in tip + 1..=best {
        let receipts = provider.receipts_by_block(number.into())?.ok_or_else(|| {
            eyre::eyre!("block {number} has no receipts: the record index cannot skip pruned ones")
        })?;
        let header = provider
            .header_by_number(number)?
            .ok_or_else(|| eyre::eyre!("block {number} has no header"))?;
        let logs = receipts
            .iter()
            .flat_map(|receipt| receipt.logs())
            .filter(|log| log.address == contract);
        let mut leaves = leaves(number, header.timestamp(), logs);
        // A build that stores records emits status changes too, which are no leaves: the block
        // that upgrades it holds them ahead of those that are, and one after a downgrade alone.
        if !leaves.is_empty() {
            let state = provider.history_by_block_number(number)?;
            let (count, _) = tree(&Storage::new(&*state, contract))?;
            let held = store.reader().leaf_count()?;
            let earlier = count
                .checked_sub(held)
                .and_then(|added| leaves.len().checked_sub(added.try_into().ok()?))
                .ok_or_else(|| {
                    eyre::eyre!("block {number}: the contract has {count} leaves, not what its events add up to")
                })?;
            leaves.drain(..earlier);
        }
        store.append(number, leaves)?;
    }
    Ok(())
}

/// Run the index until the node shuts down.
pub async fn run<Node>(
    mut ctx: ExExContext<Node>,
    mut store: Store,
    contract: Address,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = TempoPrimitives>>,
{
    // Blocks the node unwound while it was down.
    store.truncate(ctx.provider().best_block_number()?)?;
    catch_up(ctx.provider(), &mut store, contract)?;
    info!(
        target: "tempo::anchoring_index",
        tip = ?store.reader().tip()?,
        leaves = store.reader().leaf_count()?,
        "anchoring record index caught up with the chain",
    );

    while let Some(notification) = ctx.notifications.next().await {
        let notification = notification?;
        if let Some(reverted) = notification.reverted_chain() {
            store.truncate(reverted.first().number().saturating_sub(1))?;
        }
        // An error is a block the index cannot have, such as one whose receipts are pruned: every
        // later one would fail the same way.
        catch_up(ctx.provider(), &mut store, contract)?;

        // Not past the tip: a batch being synced is ahead of the head the index follows, and
        // reth prunes receipts up to the height finished.
        if let Some(committed) = notification.committed_chain()
            && store.reader().tip()? >= Some(committed.tip().number())
        {
            ctx.events
                .send(ExExEvent::FinishedHeight(committed.tip().num_hash()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloy_consensus::Header;
    use alloy_primitives::{B256, U256};
    use alloy_sol_types::SolEvent;
    use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
    use tempo_primitives::{TempoHeader, TempoReceipt, TempoTxType};

    use super::*;
    use crate::record::{
        Content,
        leaf::{RecordData, UpdateRecordStatus},
        store::tests::store,
    };

    fn log(event: &impl SolEvent) -> Log {
        Log {
            address: Address::ZERO,
            data: event.encode_log_data(),
        }
    }

    fn status(text: &str) -> Log {
        log(&UpdateRecordStatus {
            caller: Address::ZERO,
            registryId: 5,
            recordId: 1,
            index: 1,
            status: text.to_string(),
        })
    }

    fn record(record_id: u64) -> Log {
        log(&RecordData {
            registryId: 5,
            checksumHash: B256::ZERO,
            recordId: record_id,
            checksum: String::new(),
            uri: String::new(),
            checksumAlgo: String::new(),
            metadata: String::new(),
            status: String::new(),
        })
    }

    /// A chain whose contract has `leaves` leaves, the first in block `since`.
    fn chain(leaves: u64, since: u64) -> MockEthProvider<TempoPrimitives> {
        let provider = MockEthProvider::new();
        count(&provider, leaves, since);
        provider
    }

    /// The contract's tree now, in every block's state: the mock has one.
    fn count(provider: &MockEthProvider<TempoPrimitives>, leaves: u64, since: u64) {
        let tree = U256::from(leaves) | U256::from(since) << 64;
        provider.add_account(
            Address::ZERO,
            ExtendedAccount::new(0, U256::ZERO)
                .extend_storage([(B256::from(U256::from(12)), tree)]),
        );
    }

    /// Block `number`; without `logs` its receipts are pruned.
    fn add(provider: &MockEthProvider<TempoPrimitives>, number: u64, logs: Option<Vec<Log>>) {
        let inner = Header {
            number,
            timestamp: 1_798_003_896 + number,
            ..Default::default()
        };
        let header = TempoHeader {
            inner,
            ..Default::default()
        };
        provider.add_header(B256::from(U256::from(number)), header);
        if let Some(logs) = logs {
            let receipt = TempoReceipt {
                tx_type: TempoTxType::Legacy,
                success: true,
                cumulative_gas_used: 0,
                logs,
            };
            provider.add_receipts(number, vec![receipt]);
        }
    }

    #[test]
    fn an_index_starts_at_the_head_of_a_chain_without_leaves() -> eyre::Result<()> {
        let provider = chain(0, 0);
        for number in 0..5 {
            add(&provider, number, None);
        }
        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        assert_eq!(store.reader().tip()?, Some(4));

        // Status changes from before the upgrade are no leaves.
        add(&provider, 5, Some(vec![status("Superseded")]));
        catch_up(&provider, &mut store, Address::ZERO)?;
        let reader = store.reader();
        assert_eq!((reader.tip()?, reader.leaf_count()?), (Some(5), 0));

        add(&provider, 6, None);
        let error = catch_up(&provider, &mut store, Address::ZERO).unwrap_err();
        assert!(error.to_string().starts_with("block 6 has no receipts"));
        Ok(())
    }

    /// It reads no block before the first leaf's, whose receipts and state may be gone.
    #[test]
    fn an_index_starts_at_the_first_leaf() -> eyre::Result<()> {
        let provider = chain(1, 3);
        for number in 0..3 {
            add(&provider, number, None);
        }
        add(&provider, 3, Some(vec![record(2)]));
        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        let reader = store.reader();
        assert_eq!((reader.tip()?, reader.leaf_count()?), (Some(3), 1));
        assert_eq!(reader.leaf(0)?.block_number, 3);
        Ok(())
    }

    /// The block that upgrades the contract holds a status change of the build before it, and
    /// one after a downgrade holds nothing else.
    #[test]
    fn a_leaf_is_what_the_upgraded_build_emits() -> eyre::Result<()> {
        let provider = chain(2, 1);
        let elsewhere = Log {
            address: Address::repeat_byte(1),
            ..record(9)
        };
        let upgrade = vec![status("Before"), record(2), elsewhere, status("After")];
        add(&provider, 1, Some(upgrade));
        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        count(&provider, 3, 1);
        add(&provider, 2, Some(vec![record(3)]));
        catch_up(&provider, &mut store, Address::ZERO)?;
        add(&provider, 3, Some(vec![status("Downgraded")]));
        catch_up(&provider, &mut store, Address::ZERO)?;

        let reader = store.reader();
        assert_eq!((reader.tip()?, reader.leaf_count()?), (Some(3), 3));
        assert_eq!(reader.leaf(0)?.record_id, 2);
        assert_eq!(reader.leaf(0)?.timestamp, 1_798_003_897);
        assert_eq!(
            reader.leaf(1)?.content,
            Content::Status {
                change: 1,
                index: 1,
                status: "After".to_string()
            }
        );
        assert_eq!(reader.leaf(2)?.block_number, 2);

        // A leaf the contract counts and no event tells of.
        count(&provider, 5, 1);
        add(&provider, 4, Some(vec![record(4)]));
        let error = catch_up(&provider, &mut store, Address::ZERO).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("block 4: the contract has 5 leaves"),
            "{error}"
        );
        Ok(())
    }
}
