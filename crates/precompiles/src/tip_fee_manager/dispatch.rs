//! ABI dispatch for the [`TipFeeManager`] precompile.

use crate::{
    Precompile, charge_input_cost, dispatch,
    dispatch::{selector_from_calldata, unknown_selector_result},
    mutate,
    storage::Handler,
    tip_fee_manager::{
        ITIPFeeAMM, TipFeeManager,
        amm::{M, MIN_LIQUIDITY, N, SCALE},
    },
    view,
};
use alloy::{primitives::Address, sol_types::SolCall};
use evm2::precompiles::PrecompileResult;
use tempo_contracts::precompiles::IFeeManager;
impl Precompile for TipFeeManager {
    fn call(&mut self, calldata: &[u8], msg_sender: Address) -> PrecompileResult {
        if let Some(err) = charge_input_cost(&mut self.storage, calldata) {
            return err;
        }

        // NVNM: `claimFeeShares` exists from N1, the fee wallet functions from N1 and T13.
        let n1 = self.storage.nvnm_hardfork().is_n1();
        let exists = match selector_from_calldata(calldata) {
            Some(IFeeManager::claimFeeSharesCall::SELECTOR) => n1,
            Some(
                IFeeManager::feeWalletsCall::SELECTOR
                | IFeeManager::proposeFeeWalletCall::SELECTOR
                | IFeeManager::acceptFeeWalletCall::SELECTOR,
            ) => n1 && self.storage.spec().is_t13(),
            _ => true,
        };
        if !exists {
            return unknown_selector_result(calldata);
        }

        dispatch!(
            calldata,
            |call| match call {
                IFeeManager::IFeeManagerCalls {
                    // IFeeManager view functions
                    userTokens(call) => view(call, |c| self.user_tokens(c)),
                    validatorTokens(call) => view(call, |c| self.get_validator_token(c.validator)),
                    collectedFees(call) => view(call, |c| self.collected_fees[c.validator][c.token].read()),
                    feeWallets(call) => view(call, |_| {
                        let [devshare, buyback] = self.fee_wallets()?.map(Option::unwrap_or_default);
                        Ok(IFeeManager::feeWalletsReturn {
                            devshare,
                            buyback,
                            proposedDevshare: self.devshare_proposed.read()?,
                            proposedBuyback: self.buyback_proposed.read()?,
                        })
                    }),

                    // IFeeManager mutate functions
                    setValidatorToken(call) => mutate(call, msg_sender, |sender, c| {
                        let beneficiary = self.storage.beneficiary();
                        self.set_validator_token(sender, c, beneficiary)
                    }),
                    setUserToken(call) => mutate(call, msg_sender, |sender, c| self.set_user_token(sender, c)),
                    distributeFees(call) => mutate(call, msg_sender, |_, c| {
                        self.distribute_fees(c.validator, c.token)
                    }),
                    claimFeeShares(call) => mutate(call, msg_sender, |_, c| self.claim_fee_shares(c.token)),
                    proposeFeeWallet(call) => mutate(call, msg_sender, |sender, c| self.propose_fee_wallet(sender, c.wallet)),
                    acceptFeeWallet(call) => mutate(call, msg_sender, |sender, _| self.accept_fee_wallet(sender))

                }
                ITIPFeeAMM::ITIPFeeAMMCalls {
                    // ITIPFeeAMM metadata functions
                    M(call) => view(call, |_| Ok(M)),
                    N(call) => view(call, |_| Ok(N)),
                    SCALE(call) => view(call, |_| Ok(SCALE)),
                    MIN_LIQUIDITY(call) => view(call, |_| Ok(MIN_LIQUIDITY)),

                    // ITIPFeeAMM view functions
                    getPoolId(call) => view(call, |c| Ok(self.pool_id(c.userToken, c.validatorToken))),
                    getPool(call) => view(call, |c| Ok(self.get_pool(c)?.into())),
                    pools(call) => view(call, |c| Ok(self.pools[c.poolId].read()?.into())),
                    totalSupply(call) => view(call, |c| self.total_supply[c.poolId].read()),
                    liquidityBalances(call) => view(call, |c| self.liquidity_balances[c.poolId][c.user].read()),

                    // ITIPFeeAMM mutate functions
                    mint(call) => mutate(call, msg_sender, |sender, c| {
                        self.mint(sender, c.userToken, c.validatorToken, c.amountValidatorToken, c.to)
                    }),
                    burn(call) => mutate(call, msg_sender, |sender, c| {
                        let (amount_user_token, amount_validator_token) =
                            self.burn(sender, c.userToken, c.validatorToken, c.liquidity, c.to)?;
                        Ok(ITIPFeeAMM::burnReturn {
                            amountUserToken: amount_user_token,
                            amountValidatorToken: amount_validator_token,
                        })
                    }),
                    rebalanceSwap(call) => mutate(call, msg_sender, |sender, c| {
                        self.rebalance_swap(sender, c.userToken, c.validatorToken, c.amountOut, c.to)
                    })
                }
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Precompile, expect_precompile_revert,
        storage::{ContractStorage, StorageCtx, hashmap::HashMapStorageProvider},
        test_util::{TIP20Setup, assert_full_coverage, check_selector_coverage},
        tip_fee_manager::{
            FeeManagerError,
            amm::{M, MIN_LIQUIDITY, N, PoolKey, SCALE},
        },
    };
    use alloy::{
        primitives::{Address, B256, U256},
        sol_types::{SolCall, SolValue},
    };
    use tempo_chainspec::hardfork::{NvnmHardfork, TempoHardfork};
    use tempo_contracts::precompiles::{
        IFeeManager, IFeeManager::IFeeManagerCalls, ITIPFeeAMM, ITIPFeeAMM::ITIPFeeAMMCalls,
    };
    use test_case::test_case;

    #[test]
    fn test_set_validator_token() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let validator = Address::random();
        StorageCtx::enter(&mut storage, || {
            let token = TIP20Setup::create("TestToken", "TST", admin).apply()?;
            let mut fee_manager = TipFeeManager::new();

            let calldata = IFeeManager::setValidatorTokenCall {
                token: token.address(),
            }
            .abi_encode();
            fee_manager.call(&calldata, validator)?;

            // Verify token was set
            let calldata = IFeeManager::validatorTokensCall { validator }.abi_encode();
            let result = fee_manager.call(&calldata, validator)?;
            let returned_token = Address::abi_decode(result.bytes())?;
            assert_eq!(returned_token, token.address());

            Ok(())
        })
    }

    #[test]
    fn test_set_validator_token_zero_address() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let validator = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut fee_manager = TipFeeManager::new();

            let calldata = IFeeManager::setValidatorTokenCall {
                token: Address::ZERO,
            }
            .abi_encode();
            let result = fee_manager.call(&calldata, validator);
            expect_precompile_revert(&result, FeeManagerError::invalid_token());

            Ok(())
        })
    }

    #[test]
    fn test_set_user_token() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let admin = Address::random();
        let user = Address::random();
        StorageCtx::enter(&mut storage, || {
            let token = TIP20Setup::create("TestToken", "TST", admin).apply()?;
            let mut fee_manager = TipFeeManager::new();

            let calldata = IFeeManager::setUserTokenCall {
                token: token.address(),
            }
            .abi_encode();
            fee_manager.call(&calldata, user)?;

            // Verify token was set
            let calldata = IFeeManager::userTokensCall { user }.abi_encode();
            let result = fee_manager.call(&calldata, user)?;
            let returned_token = Address::abi_decode(result.bytes())?;
            assert_eq!(returned_token, token.address());

            Ok(())
        })
    }

    #[test]
    fn test_set_user_token_zero_address() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let user = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut fee_manager = TipFeeManager::new();

            let calldata = IFeeManager::setUserTokenCall {
                token: Address::ZERO,
            }
            .abi_encode();
            let result = fee_manager.call(&calldata, user);
            expect_precompile_revert(&result, FeeManagerError::invalid_token());

            Ok(())
        })
    }

    #[test]
    fn test_get_pool_id() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let token_a = Address::random();
        let token_b = Address::random();
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut fee_manager = TipFeeManager::new();

            let calldata = ITIPFeeAMM::getPoolIdCall {
                userToken: token_a,
                validatorToken: token_b,
            }
            .abi_encode();
            let result = fee_manager.call(&calldata, sender)?;

            let returned_id = B256::abi_decode(result.bytes())?;
            let expected_id = PoolKey::new(token_a, token_b).get_id();
            assert_eq!(returned_id, expected_id);

            Ok(())
        })
    }

    #[test]
    fn test_tip_fee_amm_pool_operations() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let token_a = Address::random();
        let token_b = Address::random();
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut fee_manager = TipFeeManager::new();

            // Get pool using ITIPFeeAMM interface
            let get_pool_call = ITIPFeeAMM::getPoolCall {
                userToken: token_a,
                validatorToken: token_b,
            };
            let calldata = get_pool_call.abi_encode();
            let result = fee_manager.call(&calldata, sender)?;

            // Decode and verify pool (should be empty initially)
            let pool = ITIPFeeAMM::Pool::abi_decode(result.bytes())?;
            assert_eq!(pool.reserveUserToken, 0);
            assert_eq!(pool.reserveValidatorToken, 0);

            Ok(())
        })
    }

    #[test]
    fn test_pool_id_calculation() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let token_a = Address::random();
        let token_b = Address::random();
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut fee_manager = TipFeeManager::new();

            // Get pool ID with tokens in order (a, b)
            let calldata1 = ITIPFeeAMM::getPoolIdCall {
                userToken: token_a,
                validatorToken: token_b,
            }
            .abi_encode();
            let result1 = fee_manager.call(&calldata1, sender)?;
            let id1 = B256::abi_decode(result1.bytes())?;

            // Get pool ID with tokens reversed (b, a)
            let calldata2 = ITIPFeeAMM::getPoolIdCall {
                userToken: token_b,
                validatorToken: token_a,
            }
            .abi_encode();
            let result2 = fee_manager.call(&calldata2, sender)?;
            let id2 = B256::abi_decode(result2.bytes())?;

            // Pool IDs should be different since tokens are ordered
            assert_ne!(id1, id2);

            Ok(())
        })
    }

    #[test]
    fn test_amm_constants() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let sender = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut fee_manager = TipFeeManager::new();

            let result =
                fee_manager.call(&ITIPFeeAMM::MIN_LIQUIDITYCall {}.abi_encode(), sender)?;
            assert_eq!(U256::abi_decode(result.bytes())?, MIN_LIQUIDITY);

            let result = fee_manager.call(&ITIPFeeAMM::MCall {}.abi_encode(), sender)?;
            assert_eq!(U256::abi_decode(result.bytes())?, M);

            let result = fee_manager.call(&ITIPFeeAMM::NCall {}.abi_encode(), sender)?;
            assert_eq!(U256::abi_decode(result.bytes())?, N);

            let result = fee_manager.call(&ITIPFeeAMM::SCALECall {}.abi_encode(), sender)?;
            assert_eq!(U256::abi_decode(result.bytes())?, SCALE);

            Ok(())
        })
    }

    #[test]
    fn test_fee_wallet_handover() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T13);
        storage.set_nvnm_hardfork(NvnmHardfork::N1);
        let [devshare, buyback, next] = [(); 3].map(|_| Address::random());
        storage.set_fee_wallets(devshare, buyback);
        StorageCtx::enter(&mut storage, || {
            let mut fee_manager = TipFeeManager::new();
            // The two wallets, then the two proposed for them.
            let wallets = |fee_manager: &mut TipFeeManager| {
                let calldata = IFeeManager::feeWalletsCall {}.abi_encode();
                let result = fee_manager.call(&calldata, Address::ZERO)?;
                eyre::Ok(<[Address; 4]>::abi_decode(result.bytes())?)
            };

            let calldata = IFeeManager::proposeFeeWalletCall { wallet: next }.abi_encode();
            fee_manager.call(&calldata, buyback)?;
            let proposed = [devshare, buyback, Address::ZERO, next];
            assert_eq!(wallets(&mut fee_manager)?, proposed);

            let calldata = IFeeManager::acceptFeeWalletCall {}.abi_encode();
            fee_manager.call(&calldata, next)?;
            let accepted = [devshare, next, Address::ZERO, Address::ZERO];
            assert_eq!(wallets(&mut fee_manager)?, accepted);
            Ok(())
        })
    }

    /// NVNM: the selectors unknown at a fork: `claimFeeShares` needs N1, the wallet functions T13 too.
    #[test_case(TempoHardfork::T13, NvnmHardfork::Baseline => vec!["acceptFeeWallet", "claimFeeShares", "feeWallets", "proposeFeeWallet"])]
    #[test_case(TempoHardfork::T12, NvnmHardfork::N1 => vec!["acceptFeeWallet", "feeWallets", "proposeFeeWallet"])]
    fn test_nvnm_selectors_unknown(spec: TempoHardfork, fork: NvnmHardfork) -> Vec<&'static str> {
        let mut storage = HashMapStorageProvider::new_with_spec(1, spec);
        storage.set_nvnm_hardfork(fork);
        let unknown = StorageCtx::enter(&mut storage, || {
            check_selector_coverage(
                &mut TipFeeManager::new(),
                IFeeManagerCalls::SELECTORS,
                "IFeeManager",
                IFeeManagerCalls::name_by_selector,
            )
        });
        let mut unknown: Vec<_> = unknown.into_iter().map(|(_, name)| name).collect();
        unknown.sort_unstable();
        unknown
    }

    #[test]
    fn test_tip_fee_manager_selector_coverage() -> eyre::Result<()> {
        // NVNM: with N1 and T13 every selector exists.
        let mut storage = HashMapStorageProvider::new_with_spec(1, TempoHardfork::T13);
        storage.set_nvnm_hardfork(NvnmHardfork::N1);
        StorageCtx::enter(&mut storage, || {
            let mut fee_manager = TipFeeManager::new();

            let fee_manager_unsupported = check_selector_coverage(
                &mut fee_manager,
                IFeeManagerCalls::SELECTORS,
                "IFeeManager",
                IFeeManagerCalls::name_by_selector,
            );

            let amm_unsupported = check_selector_coverage(
                &mut fee_manager,
                ITIPFeeAMMCalls::SELECTORS,
                "ITIPFeeAMM",
                ITIPFeeAMMCalls::name_by_selector,
            );

            assert_full_coverage([fee_manager_unsupported, amm_unsupported]);

            Ok(())
        })
    }
}
