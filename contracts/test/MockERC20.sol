// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity 0.8.27;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @title MockERC20 — Mintable test token for Sepolia
/// @notice Anyone can mint. For testing only.
contract MockERC20 is ERC20 {
    uint8 private immutable DECIMALS;

    /// @notice Creates the token with the given metadata
    constructor(string memory name_, string memory symbol_, uint8 decimals_) ERC20(name_, symbol_) {
        DECIMALS = decimals_;
    }

    /// @notice Token decimals set at deployment
    function decimals() public view override returns (uint8) {
        return DECIMALS;
    }

    /// @notice Mint `amount` to `to`; open to anyone (test token)
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
