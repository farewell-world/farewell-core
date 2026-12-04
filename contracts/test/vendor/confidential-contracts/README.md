Verbatim copy of the files of `@openzeppelin/confidential-contracts@0.5.3` (MIT) needed to
deploy an ERC-7984 ERC-20 wrapper in the hardhat tests (`contracts/test/MockConfidentialToken.sol`).

The package is not installed as a dependency because its peer dependency on
`@openzeppelin/contracts@^5.6.1` would upgrade the OpenZeppelin contracts that the production
contracts are compiled against (5.4.0). Zama's Sepolia cUSDT/cUSDC mocks are upgradeable
instances of this same ERC7984ERC20Wrapper (0.5.x interface).
