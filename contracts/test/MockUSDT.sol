// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity 0.8.27;

// Test mock mirroring the USDT ABI (lower-case constant, require strings, unindexed values) on purpose.
// solhint-disable use-natspec, gas-indexed-events, gas-strict-inequalities, gas-custom-errors, const-name-snakecase

/// @title MockUSDT - Tether-like ERC-20 whose transfer, transferFrom and approve return nothing
/// @notice Mirrors mainnet USDT: the functions do not return a bool, so a plain IERC20 call that decodes the
///         return value reverts and only SafeERC20 handles it. Anyone can mint. Tests only.
contract MockUSDT {
    string public name;
    string public symbol;
    uint8 public constant decimals = 6;
    uint256 public totalSupply;
    mapping(address account => uint256 amount) public balanceOf;
    mapping(address owner => mapping(address spender => uint256 amount)) public allowance;

    /// @notice ERC-20 Transfer event
    event Transfer(address indexed from, address indexed to, uint256 value);
    /// @notice ERC-20 Approval event
    event Approval(address indexed owner, address indexed spender, uint256 value);

    /// @notice Creates the token with the given metadata
    constructor(string memory name_, string memory symbol_) {
        name = name_;
        symbol = symbol_;
    }

    /// @notice Mint `amount` to `to`; open to anyone (test token)
    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    /// @notice Transfer without a return value (Tether behaviour)
    function transfer(address to, uint256 amount) external {
        _move(msg.sender, to, amount);
    }

    /// @notice Transfer from an allowance without a return value (Tether behaviour)
    function transferFrom(address from, address to, uint256 amount) external {
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "USDT: allowance");
        if (allowed != type(uint256).max) allowance[from][msg.sender] = allowed - amount;
        _move(from, to, amount);
    }

    /// @notice Approve without a return value (Tether behaviour)
    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
    }

    function _move(address from, address to, uint256 amount) private {
        require(balanceOf[from] >= amount, "USDT: balance");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
    }
}
