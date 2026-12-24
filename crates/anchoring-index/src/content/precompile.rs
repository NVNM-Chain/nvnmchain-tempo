//! Where the contract offers a `records` call to the node, by a `staticcall` to [`SERVED`]:
//! on chain an account without code, so nothing comes back and the contract answers alone.

use std::sync::Arc;

use alloy_primitives::{Address, Bytes, U256, address};
use alloy_sol_types::{Revert, SolCall as _, SolError as _};
use evm2::{
    Evm,
    evm::{
        PrewarmSet,
        precompile::{PrecompileOutput, PrecompileProvider},
    },
    interpreter::{GasTracker, Message},
    precompiles::{MovePrecompileError, PrecompileError, PrecompileId, PrecompileResult},
};
use tempo_evm::TempoEvmTypes;
use tempo_precompiles::storage::{
    PrecompileStorageProvider as _, StorageCtx, evm::EvmPrecompileStorageProvider,
};
use tracing::debug;

use super::{
    serve::{self, Answer, recordsCall, recordsReturn},
    store::Reader,
};
use crate::state::Words;

/// The last 20 bytes of `keccak256("nvnm.anchoring.served")`, which no account will ever hold.
const SERVED: Address = address!("0x9AD0B44AEdDEc255D358CCa39eb620D47537cCBd");

/// Answer `contract`'s offers from `reader`, in every call the node runs from here on.
pub(super) fn serve(
    reader: Reader,
    contract: Address,
    head: Arc<dyn Fn() -> eyre::Result<u64> + Send + Sync>,
) -> eyre::Result<()> {
    let wrap = move |precompiles| -> Box<dyn PrecompileProvider<TempoEvmTypes>> {
        Box::new(Served {
            precompiles,
            reader: reader.clone(),
            contract,
            head: head.clone(),
            waited: false,
        })
    };
    tempo_evm::CALL_PRECOMPILES
        .set(Box::new(wrap))
        .map_err(|_| eyre::eyre!("another wrapper of call precompiles is already installed"))
}

/// The contract's storage in the state the call runs on.
struct State(Address);

impl Words for State {
    fn word(&self, slot: U256) -> eyre::Result<U256> {
        StorageCtx
            .sload(self.0, slot)
            .map_err(|error| eyre::eyre!("{error:?}"))
    }
}

/// An EVM's precompiles, and the index at [`SERVED`] beside them.
struct Served {
    precompiles: Box<dyn PrecompileProvider<TempoEvmTypes>>,
    reader: Reader,
    contract: Address,
    /// The node's head, which the index follows.
    head: Arc<dyn Fn() -> eyre::Result<u64> + Send + Sync>,
    /// The index was waited for: once an EVM, or a loop of calls would hold the node's thread.
    waited: bool,
}

impl PrecompileProvider<TempoEvmTypes> for Served {
    fn addresses(&self) -> Vec<Address> {
        self.precompiles.addresses()
    }

    // Without `SERVED`: the call to it costs what the call to an empty account costs on chain.
    fn warm_addresses(&self, warm: &mut PrewarmSet) {
        self.precompiles.warm_addresses(warm);
    }

    fn precompile_ids(&self) -> Vec<(Address, PrecompileId)> {
        self.precompiles.precompile_ids()
    }

    fn contains(&self, address: &Address) -> bool {
        *address == SERVED || self.precompiles.contains(address)
    }

    fn move_precompiles(
        &mut self,
        moves: &[(Address, Address)],
    ) -> Result<(), MovePrecompileError> {
        self.precompiles.move_precompiles(moves)
    }

    fn execute(
        &mut self,
        evm: &mut Evm<'_, TempoEvmTypes>,
        message: &Message<TempoEvmTypes>,
        gas: &mut GasTracker,
    ) -> Option<PrecompileResult> {
        if message.call_target != SERVED {
            return self.precompiles.execute(evm, message, gas);
        }
        // Input may borrow the caller's memory, so resolve it before storage borrows the EVM.
        let input = evm.message_input(message).to_vec();
        let spec = evm.config_spec_id();
        let block: u64 = evm.block().number.saturating_to();
        let waited = std::mem::replace(&mut self.waited, true);
        let mut storage = EvmPrecompileStorageProvider::new(evm, gas, spec, true);
        // Every record costs a word read at its full price, so a call cannot have the node read
        // more of them by asking again.
        storage.set_cold_pricing(true);
        let answer = StorageCtx::enter(&mut storage, || {
            // No further than the head: a call may name a block the node has yet to see.
            let block = block.min((self.head)()?);
            if !waited {
                self.reader.reach(block)?;
            }
            serve::records(&self.reader, &State(self.contract), &input, block)
        })
        .unwrap_or_else(|error| {
            debug!(target: "tempo::anchoring_index", %error, "anchoring content index did not answer a call");
            Answer::Unserved
        });
        Some(match answer {
            Answer::Unserved => Ok(PrecompileOutput::new(Bytes::new())),
            Answer::Refused(reason) => Err(PrecompileError::Revert(
                Revert::from(reason).abi_encode().into(),
            )),
            Answer::Records(records) => {
                let answer = recordsReturn {
                    recordsOut: records,
                    paginationOut: Default::default(),
                };
                Ok(PrecompileOutput::new(
                    recordsCall::abi_encode_returns(&answer).into(),
                ))
            }
        })
    }
}
