// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity 0.8.27;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ZamaEthereumConfig} from "@fhevm/solidity/config/ZamaConfig.sol";
import {ERC7984} from "./vendor/confidential-contracts/token/ERC7984/ERC7984.sol";
import {ERC7984ERC20Wrapper} from "./vendor/confidential-contracts/token/ERC7984/extensions/ERC7984ERC20Wrapper.sol";

/// @title MockConfidentialToken - ERC-7984 wrapper of an ERC-20, as Zama's cUSDT/cUSDC on Sepolia
/// @notice OpenZeppelin's ERC7984ERC20Wrapper (reference implementation). Tests only.
contract MockConfidentialToken is ZamaEthereumConfig, ERC7984ERC20Wrapper {
    /// @notice Wrap `underlying_` as a confidential token
    constructor(
        IERC20 underlying_,
        string memory name_,
        string memory symbol_
    ) ERC7984(name_, symbol_, "") ERC7984ERC20Wrapper(underlying_) {}
}
