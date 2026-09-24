// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity 0.8.27;

import {Farewell} from "../Farewell.sol";

/// @title FarewellForce - minimal measurement-only variant
/// @notice SEPOLIA / HARDHAT ONLY. Adds a single onlyOwner backdating function so a
///         registered user can be moved past the grace boundary without waiting,
///         letting the unmodified markDeceased and claim paths be exercised for gas
///         measurement. Unlike FarewellTestMode, stays under the EIP-170 size limit.
contract FarewellForce is Farewell {
    error ForceChainNotAllowed();

    constructor(address initialOwner, address _extension) Farewell(initialOwner, _extension) {
        if (block.chainid != 11155111 && block.chainid != 31337) revert ForceChainNotAllowed();
    }

    /// @notice Backdate a registered user's lastCheckIn by `backdateSeconds`.
    function forceBackdate(address userAddr, uint256 backdateSeconds) external onlyOwner onlyRegistered(userAddr) {
        User storage u = users[userAddr];
        uint64 ts = uint64(block.timestamp);
        u.lastCheckIn = backdateSeconds >= block.timestamp ? 1 : ts - uint64(backdateSeconds);
    }
}
