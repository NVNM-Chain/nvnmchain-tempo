//! The Execution Extension that fills the index from the contract's logs.

use alloy_consensus::{BlockHeader as _, TxReceipt};
use alloy_eips::BlockNumHash;
use alloy_primitives::{Address, Log};
use futures::StreamExt as _;
use reth_ethereum::exex::{ExExContext, ExExEvent};
use reth_node_api::{FullNodeComponents, NodeTypes};
use reth_storage_api::{
    BlockNumReader, HeaderProvider, ReceiptProvider, StateProviderFactory,
    errors::provider::ProviderError,
};
use tempo_primitives::TempoPrimitives;
use tracing::{debug, error, info};

use super::{
    Store,
    leaf::leaves,
    query::{peaks, tree},
};
use crate::state::Storage;

/// The most blocks [`catch_up`] reads in one call.
const BATCH: u64 = 1_000;

/// Run the index until the node shuts down. Once it has stopped the node goes on, and the RPC
/// says why.
pub async fn run<Node>(
    mut ctx: ExExContext<Node>,
    store: Store,
    contract: Address,
) -> eyre::Result<()>
where
    Node: FullNodeComponents<Types: NodeTypes<Primitives = TempoPrimitives>>,
{
    let reader = store.reader();
    let mut store = read_on(ctx.provider(), store, contract).await?;
    if reader.stopped.get().is_none() {
        info!(
            target: "tempo::anchoring_index",
            tip = ?reader.tip()?,
            leaves = reader.leaf_count()?,
            "anchoring record index caught up with the chain",
        );
    }

    while let Some(notification) = ctx.notifications.next().await {
        let notification = notification?;
        store = read_on(ctx.provider(), store, contract).await?;

        // Reth prunes receipts up to the height reported, so not past the tip: a batch being
        // synced is ahead of the head the index follows. A stopped index needs none.
        if let Some(committed) = notification.committed_chain()
            && (reader.stopped.get().is_some()
                || reader.tip()?.map(|tip| tip.number) >= Some(committed.tip().number()))
        {
            ctx.events
                .send(ExExEvent::FinishedHeight(committed.tip().num_hash()))?;
        }
    }
    Ok(())
}

/// Read up to the head, a batch at a time on a blocking thread, so that the node can shut the
/// index down between two. A block the index cannot read, such as one whose receipts are pruned,
/// stops it for good: every later call would fail the same way.
async fn read_on<Provider>(
    provider: &Provider,
    mut store: Store,
    contract: Address,
) -> eyre::Result<Store>
where
    Provider: BlockNumReader
        + HeaderProvider
        + ReceiptProvider<Receipt: TxReceipt<Log = Log>>
        + StateProviderFactory
        + Clone
        + Send
        + 'static,
{
    let stopped = store.reader().stopped;
    while stopped.get().is_none() {
        let provider = provider.clone();
        let batch = move || {
            let more = catch_up(&provider, &mut store, contract);
            (store, more)
        };
        let (back, more) = tokio::task::spawn_blocking(batch).await?;
        store = back;
        match more {
            Ok(true) => {}
            Ok(false) => break,
            Err(error) => {
                error!(target: "tempo::anchoring_index", %error, "anchoring record index stopped");
                stopped.get_or_init(|| error.to_string());
            }
        }
    }
    Ok(store)
}

/// Bring the index level with the node's chain: take back what the node replaced, then read the
/// receipts of up to [`BATCH`] blocks past its tip. The node is asked for them, not a
/// notification, so one path serves the first backfill, a restart, a new block and a reorg.
/// Returns whether blocks are left to read.
fn catch_up<Provider>(
    provider: &Provider,
    store: &mut Store,
    contract: Address,
) -> eyre::Result<bool>
where
    Provider: BlockNumReader
        + HeaderProvider
        + ReceiptProvider<Receipt: TxReceipt<Log = Log>>
        + StateProviderFactory,
{
    let best = provider.best_block_number()?;
    let reader = store.reader();
    // The state after a block; none while the node is syncing or once it replaced the block,
    // and what needs it waits for the next call.
    let state_of = |hash| match provider.history_by_block_hash(hash) {
        Err(ProviderError::StateUnavailableDuringSync | ProviderError::BlockHashNotFound(_)) => {
            Ok(None)
        }
        state => state.map(Some),
    };
    if let Some(tip) = reader.tip()?
        && provider.block_hash(tip.number)? != Some(tip.hash)
    {
        // The node replaced or unwound the tip: keep the leaves of the blocks it still has.
        let mut kept = None;
        for block in reader.leaf_blocks() {
            let block = block?;
            if provider.block_hash(block.number)? == Some(block.hash) {
                kept = Some(block);
                break;
            }
        }
        store.truncate(kept)?;
    }
    let mut tip = match reader.tip()? {
        Some(tip) => tip,
        None => {
            // Start at the block before the first leaf, or at the head while there is none:
            // nothing earlier holds a leaf. A node that is syncing, or has unwound below that
            // block, is asked again on the next call.
            let state = match provider.latest() {
                Err(ProviderError::StateUnavailableDuringSync) => return Ok(false),
                state => state?,
            };
            let (_, since) = tree(&Storage::new(&*state, contract))?;
            let number = since.checked_sub(1).unwrap_or(best);
            let Some(hash) = provider.block_hash(number)? else {
                return Ok(false);
            };
            let before = BlockNumHash::new(number, hash);
            store.append(before, vec![])?;
            before
        }
    };
    // Blocks that add no leaf are not read: the tree only grows, so the last block whose tree
    // still is the index's leaves is found by halving. Peaks are compared, not only the count:
    // the node may have replaced a block the index kept by one with as many leaves.
    if tip.number + 1 < best {
        let count = reader.leaf_count()?;
        let held = reader.peaks(count)?;
        let same = |number| {
            let Some(hash) = provider.block_hash(number)? else {
                return Ok(None);
            };
            let Some(state) = state_of(hash)? else {
                return Ok(None);
            };
            let words = Storage::new(&*state, contract);
            let same = tree(&words)?.0 == count && peaks(&words, count)? == held;
            Ok(same.then_some(BlockNumHash::new(number, hash)))
        };
        // Not if the node replaced the tip during the search: the blocks in its place may hold
        // the same leaves in other blocks than the index has them in. The next call cuts back.
        if let Some(last) = last_some(tip.number, best, same)?
            && provider.block_hash(tip.number)? == Some(tip.hash)
        {
            debug!(
                target: "tempo::anchoring_index",
                from = tip.number,
                to = last.number,
                "no leaf in these blocks: not read",
            );
            tip = last;
            store.append(tip, vec![])?;
        }
    }
    let last = best.min(tip.number + BATCH);
    for number in tip.number + 1..=last {
        let Some(header) = provider.sealed_header(number)? else {
            // The node unwound below this block since the head was read: the next call follows.
            if provider.block_hash(number)?.is_none() {
                return Ok(false);
            }
            eyre::bail!("block {number} has no header");
        };
        // The node replaced the tip since it was read: the next call cuts the index back.
        if header.parent_hash() != tip.hash {
            return Ok(false);
        }
        // Read by hash, the receipts and the state are this block's even if the node replaces
        // it meanwhile. The next call then reads the block in its place.
        let block = header.num_hash();
        let Some(receipts) = provider.receipts_by_block(block.hash.into())? else {
            if provider.block_hash(number)? != Some(block.hash) {
                return Ok(false);
            }
            eyre::bail!("block {number} has no receipts: the record index cannot skip pruned ones");
        };
        let mut logs = receipts
            .iter()
            .flat_map(|receipt| receipt.logs())
            .filter(|log| log.address == contract)
            .peekable();
        let emitted = logs.peek().is_some();
        let leaves = leaves(number, header.timestamp(), logs);
        // A contract build that adds leaves these events do not tell of cannot be indexed.
        // Checked wherever the contract emits: no build adds a leaf without an event.
        if emitted {
            let Some(state) = state_of(block.hash)? else {
                return Ok(false);
            };
            let (count, _) = tree(&Storage::new(&*state, contract))?;
            let held = reader.leaf_count()?;
            eyre::ensure!(
                count.checked_sub(held) == leaves.len().try_into().ok(),
                "block {number}: the contract has {count} leaves, not what its events add up to"
            );
        }
        tip = block;
        store.append(tip, leaves)?;
    }
    Ok(last < best)
}

/// The value `at` gives for the highest number in `low + 1..=high` that has one. `at` must give
/// none past the first number it gives none for.
fn last_some<T>(
    mut low: u64,
    mut high: u64,
    mut at: impl FnMut(u64) -> eyre::Result<Option<T>>,
) -> eyre::Result<Option<T>> {
    // The top first: where nothing changed, it is the only one asked.
    let mut found = at(high)?;
    if found.is_none() {
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            match at(middle)? {
                None => high = middle,
                some => {
                    found = some;
                    low = middle;
                }
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use alloy_consensus::Header;
    use alloy_primitives::{B256, Sealable as _, U256, keccak256};
    use alloy_sol_types::SolEvent;
    use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
    use reth_storage_api::BlockHashReader as _;
    use tempo_contracts::anchoring::{ANCHORING_PEAKS_SLOT, ANCHORING_TREE_SLOT};
    use tempo_primitives::{TempoHeader, TempoReceipt, TempoTxType};

    use super::*;
    use crate::record::{
        Content,
        leaf::{RecordData, StatusChange, UpdateRecordStatus},
        mmr::heights,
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

    /// What follows a status set in a registry that stores no records: its number there.
    fn change(change: u64) -> Log {
        log(&StatusChange {
            registryId: 5,
            change,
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

    /// The contract's peaks, in every block's state, are those of the leaves the index holds.
    fn agree(provider: &MockEthProvider<TempoPrimitives>, store: &Store) {
        let reader = store.reader();
        let count = reader.leaf_count().unwrap();
        let peaks = heights(count)
            .zip(reader.peaks(count).unwrap())
            .map(|(height, peak)| {
                let slot = ANCHORING_PEAKS_SLOT + U256::from(height);
                (B256::from(slot), peak.into())
            });
        let contract = provider.accounts.lock()[&Address::ZERO].clone();
        provider.add_account(Address::ZERO, contract.extend_storage(peaks));
    }

    /// A record of another contract.
    fn elsewhere() -> Log {
        Log {
            address: Address::repeat_byte(1),
            ..record(9)
        }
    }

    /// A chain of `blocks` from 0, whose contract has `leaves` leaves, the first in block `since`.
    fn chain(
        leaves: u64,
        since: u64,
        blocks: impl IntoIterator<Item = Option<Vec<Log>>>,
    ) -> MockEthProvider<TempoPrimitives> {
        let provider = MockEthProvider::new();
        count(&provider, leaves, since);
        for (number, logs) in (0..).zip(blocks) {
            add(&provider, number, logs);
        }
        provider
    }

    /// The index's tip and how many leaves it holds.
    fn held(store: &Store) -> eyre::Result<(Option<BlockNumHash>, u64)> {
        let reader = store.reader();
        Ok((reader.tip()?, reader.leaf_count()?))
    }

    /// The node's block `number`, if it has one.
    fn block(provider: &MockEthProvider<TempoPrimitives>, number: u64) -> Option<BlockNumHash> {
        let hash = provider.block_hash(number).unwrap();
        hash.map(|hash| BlockNumHash::new(number, hash))
    }

    /// The contract's tree now, in every block's state: the mock has one.
    fn count(provider: &MockEthProvider<TempoPrimitives>, leaves: u64, since: u64) {
        let tree = U256::from(leaves) | U256::from(since) << 64;
        provider.add_account(
            Address::ZERO,
            ExtendedAccount::new(0, U256::ZERO)
                .extend_storage([(B256::from(ANCHORING_TREE_SLOT), tree)]),
        );
    }

    /// Block `number` on the one before it; without `logs` its receipts are pruned.
    fn add(provider: &MockEthProvider<TempoPrimitives>, number: u64, logs: Option<Vec<Log>>) {
        let parent = number
            .checked_sub(1)
            .and_then(|parent| block(provider, parent));
        let inner = Header {
            number,
            parent_hash: parent.unwrap_or_default().hash,
            timestamp: 1_798_003_896 + number,
            // Other logs make another block.
            receipts_root: keccak256(format!("{logs:?}")),
            ..Default::default()
        };
        let header = TempoHeader {
            inner,
            ..Default::default()
        };
        provider.add_header(header.hash_slow(), header);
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
        let provider = chain(0, 0, vec![None; 5]);
        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&provider, 4), 0));

        // A status set in a registry that stores records is no leaf.
        add(&provider, 5, Some(vec![status("Superseded")]));
        catch_up(&provider, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&provider, 5), 0));

        add(&provider, 6, None);
        let error = catch_up(&provider, &mut store, Address::ZERO).unwrap_err();
        assert!(error.to_string().starts_with("block 6 has no receipts"));
        Ok(())
    }

    /// It reads no block before the first leaf's, whose receipts and state may be gone.
    #[test]
    fn an_index_starts_at_the_first_leaf() -> eyre::Result<()> {
        let provider = chain(1, 3, [None, None, None, Some(vec![record(2)])]);
        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&provider, 3), 1));
        assert_eq!(store.reader().leaf(0)?.block_number, 3);
        Ok(())
    }

    /// A status is a leaf where its `StatusChange` follows: one set alone is none, ahead of a
    /// leaf in its block or past one.
    #[test]
    fn a_status_is_a_leaf_where_its_change_follows() -> eyre::Result<()> {
        let logs = vec![
            status("Before"),
            record(2),
            elsewhere(),
            status("After"),
            change(1),
        ];
        let provider = chain(2, 1, [None, Some(logs)]);
        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        count(&provider, 3, 1);
        add(&provider, 2, Some(vec![record(3), status("Downgraded")]));
        catch_up(&provider, &mut store, Address::ZERO)?;

        assert_eq!(held(&store)?, (block(&provider, 2), 3));
        let reader = store.reader();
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
        assert_eq!(reader.leaf(2)?.record_id, 3);

        // A leaf the contract counts and no event this knows tells of.
        count(&provider, 4, 1);
        add(&provider, 3, Some(vec![status("Unmarked")]));
        let error = catch_up(&provider, &mut store, Address::ZERO).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("block 3: the contract has 4 leaves"),
            "{error}"
        );
        Ok(())
    }

    /// As when the index was off while the node replaced blocks, and is on again past them.
    #[test]
    fn an_index_leaves_the_blocks_the_node_replaced() -> eyre::Result<()> {
        let was = chain(1, 1, [None, Some(vec![record(1)])]);
        let (_dir, mut store) = store()?;
        catch_up(&was, &mut store, Address::ZERO)?;
        count(&was, 2, 1);
        add(&was, 2, Some(vec![elsewhere()]));
        add(&was, 3, Some(vec![record(2)]));
        catch_up(&was, &mut store, Address::ZERO)?;
        assert_eq!(store.reader().leaf(1)?.block_number, 3);

        // Record 2 is in block 2 of this one.
        let first = Some(vec![record(1)]);
        let second = Some(vec![record(2)]);
        let now = chain(2, 1, [None, first, second, Some(vec![]), Some(vec![])]);
        catch_up(&now, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&now, 4), 2));
        let reader = store.reader();
        assert_eq!(reader.leaf(0)?.block_number, 1);
        assert_eq!(reader.leaf(1)?.block_number, 2);
        assert_eq!(reader.leaf(1)?.timestamp, 1_798_003_898);
        Ok(())
    }

    /// A block with a record and more than a batch of blocks after it. Its contract's peaks
    /// are not the index's, so every block is read.
    fn long() -> MockEthProvider<TempoPrimitives> {
        let rest = vec![Some(vec![]); BATCH as usize + 1];
        chain(1, 1, [None, Some(vec![record(1)])].into_iter().chain(rest))
    }

    #[test]
    fn one_call_reads_no_more_than_a_batch() -> eyre::Result<()> {
        let provider = long();
        let (_dir, mut store) = store()?;
        assert!(catch_up(&provider, &mut store, Address::ZERO)?);
        assert_eq!(held(&store)?, (block(&provider, BATCH), 1));
        assert!(!catch_up(&provider, &mut store, Address::ZERO)?);
        assert_eq!(held(&store)?, (block(&provider, BATCH + 2), 1));
        Ok(())
    }

    #[tokio::test]
    async fn the_index_is_read_on_to_the_head() -> eyre::Result<()> {
        let provider = long();
        let (_dir, store) = store()?;
        let store = read_on(&provider, store, Address::ZERO).await?;
        assert_eq!(held(&store)?, (block(&provider, BATCH + 2), 1));
        assert_eq!(store.reader().stopped.get(), None);
        Ok(())
    }

    #[tokio::test]
    async fn a_block_the_index_cannot_read_stops_it() -> eyre::Result<()> {
        let provider = chain(1, 1, [None, None]);
        let (_dir, store) = store()?;
        let store = read_on(&provider, store, Address::ZERO).await?;
        assert_eq!(
            store.reader().stopped.get().map(String::as_str),
            Some("block 1 has no receipts: the record index cannot skip pruned ones")
        );
        assert_eq!(held(&store)?, (block(&provider, 0), 0));
        Ok(())
    }

    #[test]
    fn the_last_of_a_run_is_found_by_halving() -> eyre::Result<()> {
        for high in 5..40 {
            // The first number that gives nothing; one past `high` if all give.
            for first in 4..=high + 1 {
                let mut asked = 0;
                let found = last_some(3, high, |number| {
                    asked += 1;
                    Ok((number < first).then_some(number))
                })?;
                assert_eq!(found, (first > 4).then_some(first - 1), "{first} of {high}");
                assert!(asked <= 7, "{asked} asked for {first} of {high}");
            }
        }
        Ok(())
    }

    /// Blocks without leaves that the index never read: they are not, which these cannot be.
    #[test]
    fn an_index_passes_the_blocks_that_hold_no_leaf() -> eyre::Result<()> {
        let provider = chain(1, 1, [None, Some(vec![record(1)])]);
        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        for number in 2..5 {
            add(&provider, number, None);
        }
        agree(&provider, &store);
        catch_up(&provider, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&provider, 4), 1));
        Ok(())
    }

    /// Blocks without leaves, replaced and then unwound: none is read again, which these cannot
    /// be.
    #[test]
    fn an_index_keeps_its_leaves_under_other_blocks_without_any() -> eyre::Result<()> {
        let first = Some(vec![record(1)]);
        let blocks = [None, first.clone(), Some(vec![elsewhere()]), Some(vec![])];
        let was = chain(1, 1, blocks);
        let (_dir, mut store) = store()?;
        catch_up(&was, &mut store, Address::ZERO)?;

        let now = chain(1, 1, [None, first.clone(), None, None]);
        agree(&now, &store);
        catch_up(&now, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&now, 3), 1));

        // Back to its block 1, the one block left is read.
        let unwound = chain(1, 1, [None, first, Some(vec![])]);
        catch_up(&unwound, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&unwound, 2), 1));
        Ok(())
    }

    /// As when the node replaces a kept block by one with as many leaves, where their count alone
    /// would pass the blocks after it unread.
    #[test]
    fn an_index_reads_on_where_the_contract_holds_other_leaves() -> eyre::Result<()> {
        let first = Some(vec![record(1)]);
        let was = chain(1, 1, [None, first.clone(), Some(vec![elsewhere()])]);
        let (_dir, mut store) = store()?;
        catch_up(&was, &mut store, Address::ZERO)?;

        // One leaf here too, under another peak than the index's.
        let now = chain(1, 1, [None, first, None, None]);
        let error = catch_up(&now, &mut store, Address::ZERO).unwrap_err();
        assert!(
            error.to_string().starts_with("block 2 has no receipts"),
            "{error}"
        );
        Ok(())
    }

    /// It starts over where the contract's first leaf now is.
    #[test]
    fn an_index_with_no_leaf_the_node_has_starts_over() -> eyre::Result<()> {
        let was = chain(1, 2, [None, Some(vec![elsewhere()]), Some(vec![record(1)])]);
        let (_dir, mut store) = store()?;
        catch_up(&was, &mut store, Address::ZERO)?;
        assert_eq!(store.reader().leaf(0)?.block_number, 2);

        let now = chain(1, 1, [None, Some(vec![record(1)]), Some(vec![])]);
        catch_up(&now, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&now, 2), 1));
        assert_eq!(store.reader().leaf(0)?.block_number, 1);
        Ok(())
    }

    /// As when the node unwinds below the block before the first leaf while the index starts.
    #[test]
    fn an_index_starts_once_the_node_has_the_block_before_the_first_leaf() -> eyre::Result<()> {
        let provider = chain(1, 5, [None, Some(vec![])]);
        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        assert_eq!(store.reader().tip()?, None);
        Ok(())
    }

    /// As when the node unwinds below a block after the head was read.
    #[test]
    fn a_block_the_node_unwound_is_not_missed() -> eyre::Result<()> {
        let provider = chain(1, 2, [None, Some(vec![])]);
        add(&provider, 3, Some(vec![]));
        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&provider, 1), 0));
        Ok(())
    }

    /// As when the node replaces a block between two reads of it.
    #[test]
    fn a_block_replaced_while_it_is_read_is_not_indexed() -> eyre::Result<()> {
        let provider = chain(1, 2, [None, Some(vec![]), Some(vec![record(1)])]);
        // Its header is another's than the one its receipts are under.
        let mut headers = provider.headers.lock();
        let read = headers.values_mut().find(|header| header.number() == 2);
        read.expect("block 2").inner.gas_used = 1;
        drop(headers);

        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&provider, 1), 0));
        Ok(())
    }

    /// As when the node replaces the tip while the blocks past it are read.
    #[test]
    fn a_block_on_another_than_the_tip_is_not_indexed() -> eyre::Result<()> {
        let provider = chain(1, 2, [None, Some(vec![])]);
        let (_dir, mut store) = store()?;
        catch_up(&provider, &mut store, Address::ZERO)?;
        // Block 2 comes on another block 1, and the index's is back in its place.
        let tip = provider.headers.lock().clone();
        provider
            .headers
            .lock()
            .retain(|_, header| header.number() != 1);
        add(&provider, 1, Some(vec![elsewhere()]));
        add(&provider, 2, Some(vec![record(1)]));
        provider
            .headers
            .lock()
            .retain(|_, header| header.number() != 1);
        provider.headers.lock().extend(tip);

        catch_up(&provider, &mut store, Address::ZERO)?;
        assert_eq!(held(&store)?, (block(&provider, 1), 0));
        Ok(())
    }
}
