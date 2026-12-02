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

        // NVNM: `claimFeeShares` does not exist before N1, nor the wallet functions before N2.
        let nvnm = self.storage.nvnm_hardfork();
        let missing = selector_from_calldata(calldata).is_some_and(|selector| match selector {
            IFeeManager::claimFeeSharesCall::SELECTOR => !nvnm.is_n1(),
            IFeeManager::feeWalletsCall::SELECTOR
            | IFeeManager::proposeFeeWalletCall::SELECTOR
            | IFeeManager::acceptFeeWalletCall::SELECTOR => !nvnm.is_n2(),
            _ => false,
        });
        if missing {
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
        test_util::{TIP20Setup, assert_full_coverage, check_selector_coverage, revert_bytes},
        tip_fee_manager::{
            FeeManagerError, FeeManagerEvent,
            amm::{M, MIN_LIQUIDITY, N, PoolKey, SCALE},
        },
    };
    use alloy::{
        primitives::{Address, B256, U256},
        sol_types::{SolCall, SolError, SolValue},
    };
    use tempo_chainspec::hardfork::NvnmHardfork;
    use tempo_contracts::precompiles::{
        IFeeManager, IFeeManager::IFeeManagerCalls, ITIPFeeAMM, ITIPFeeAMM::ITIPFeeAMMCalls,
        UnknownFunctionSelector,
    };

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
    fn test_fee_manager_invalid_token_error() -> eyre::Result<()> {
        let mut storage = HashMapStorageProvider::new(1);
        let user = Address::random();
        let validator = Address::random();
        StorageCtx::enter(&mut storage, || {
            let mut fee_manager = TipFeeManager::new();

            // Test setValidatorToken with zero address
            let set_validator_call = IFeeManager::setValidatorTokenCall {
                token: Address::ZERO,
            };
            let result = fee_manager.call(&set_validator_call.abi_encode(), validator);
            expect_precompile_revert(&result, FeeManagerError::invalid_token());

            // Test setUserToken with zero address
            let set_user_call = IFeeManager::setUserTokenCall {
                token: Address::ZERO,
            };
            let result = fee_manager.call(&set_user_call.abi_encode(), user);
            expect_precompile_revert(&result, FeeManagerError::invalid_token());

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
        let mut storage = HashMapStorageProvider::new(1);
        storage.set_nvnm_hardfork(NvnmHardfork::N2);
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
            fee_manager.assert_emitted_events(vec![
                FeeManagerEvent::fee_wallet_proposed(buyback, next),
                FeeManagerEvent::fee_wallet_set(buyback, next),
            ]);
            Ok(())
        })
    }

    #[test]
    fn test_tip_fee_manager_selector_coverage() -> eyre::Result<()> {
        let claim = IFeeManager::claimFeeSharesCall::SELECTOR;
        let wallets = [
            IFeeManager::feeWalletsCall::SELECTOR,
            IFeeManager::proposeFeeWalletCall::SELECTOR,
            IFeeManager::acceptFeeWalletCall::SELECTOR,
        ];
        let mut storage = HashMapStorageProvider::new(1);
        let all = [&[claim][..], &wallets].concat();
        for (fork, missing) in [
            (NvnmHardfork::Baseline, &all[..]),
            (NvnmHardfork::N1, &wallets[..]),
        ] {
            storage.set_nvnm_hardfork(fork);
            StorageCtx::enter(&mut storage, || {
                for selector in missing {
                    let result = TipFeeManager::new().call(selector, Address::ZERO);
                    let decoded = UnknownFunctionSelector::abi_decode(revert_bytes(&result))?;
                    assert_eq!(decoded.selector.as_slice(), selector, "{fork:?}");
                }
                eyre::Ok(())
            })?;
        }

        storage.set_nvnm_hardfork(NvnmHardfork::N2);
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
