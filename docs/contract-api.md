# Farewell Contract API Reference

Complete API documentation for the Farewell smart contract. This is the authoritative reference for all public
functions, events, constants, enums, and structs.

## Overview

**Contract**: `Farewell.sol`

**Inheritance**:

- `Initializable` — OpenZeppelin proxy initialization
- `UUPSUpgradeable` — UUPS upgradeable proxy pattern
- `OwnableUpgradeable` — Owner-based access control
- `ReentrancyGuardUpgradeable` — Reentrancy protection

**FHE Runtime**: Zama FHEVM (coprocessor-backed encrypted types)

**Solidity Version**: 0.8.27

**License**: BSD 3-Clause Clear

---

## Deployed Addresses

| Network     | Chain ID | Contract Address           |
| ----------- | -------- | -------------------------- |
| **Sepolia** | 11155111 | See `deployments/sepolia/` |
| **Hardhat** | 31337    | Local deployment (varies)  |

---

## Getting the ABI

After cloning the repository, compile the contract:

```bash
npx hardhat compile
```

The contract ABI and bytecode are available at:

```
artifacts/contracts/Farewell.sol/Farewell.json
```

For web3 integrations, the ABI can be imported into TypeScript tooling to generate typed bindings.

---

## Constants

All constants are immutable and defined at compile-time.

| Constant               | Type      | Value         | Description                                                                                                                              |
| ---------------------- | --------- | ------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `DEFAULT_CHECKIN`      | `uint64`  | `30 days`     | Default check-in period if not specified during registration                                                                             |
| `DEFAULT_GRACE`        | `uint64`  | `7 days`      | Default grace period if not specified during registration                                                                                |
| `MAX_NAME_BYTE_LEN`    | `uint32`  | `128`         | Maximum name length in bytes. Names are padded to this length to prevent length leakage via FHE. Equals 4 × 32-byte limbs (128 bytes).   |
| `MAX_EMAIL_BYTE_LEN`   | `uint32`  | `224`         | Maximum email length in bytes. Emails are padded to this length to prevent length leakage via FHE. Equals 7 × 32-byte limbs (224 bytes). |
| `MAX_PAYLOAD_BYTE_LEN` | `uint32`  | `10240`       | Maximum encrypted payload size (10 KB). Prevents extremely large messages from being stored.                                             |
| `BASE_REWARD`          | `uint256` | `0.01 ether`  | Base ETH reward per message with delivery proof. Used when calculating `calculateReward()`.                                              |
| `REWARD_PER_KB`        | `uint256` | `0.005 ether` | Additional reward per KB of payload size. Incentivizes larger messages proportionally.                                                   |
| `MAX_COUNCIL_SIZE`     | `uint256` | `20`          | Maximum council members per user. Prevents council voting from becoming too expensive (O(n) operations).                                 |
| `DELIVERY_DEADLINE`    | `uint64`  | `72 hours`    | Time after `claim()` within which the claimer must complete delivery proofs. After expiry, `resetClaim()` can unclaim the message.       |

---

## Enums

### UserStatus

Returned by `getUserState()`. Represents the lifecycle state of a user.

```solidity
enum UserStatus {
  Alive, // 0 - User is within check-in period (liveness confirmed)
  Grace, // 1 - User missed check-in but within grace period (council may vote)
  Deceased, // 2 - User is deceased (messages claimable)
  FinalAlive // 3 - User was voted alive by council (timer restarted; expires with the new check-in period)
}
```

**Status Transitions**:

- `Alive` → `Grace` — Check-in period expires
- `Alive` → `Deceased` — Manually marked deceased via `markDeceased()` after timeout
- `Grace` → `Alive` (to `FinalAlive`) — Council votes alive before grace expires
- `Grace` → `Deceased` — Council votes dead or grace period expires without majority

---

## Data Structures

### ZkEmailProof

```solidity
struct ZkEmailProof {
  uint256[2] pA; // Groth16 proof component A
  uint256[2][2] pB; // Groth16 proof component B (2x2 matrix)
  uint256[2] pC; // Groth16 proof component C
  uint256[] publicSignals; // Public circuit outputs:
  // [0] = Poseidon hash of recipient email salted with sender address
  // [1] = DKIM public key hash (RSA-2048)
  // [2] = Delivery commitment: Poseidon6(PackBytes(package line in the email body))
  // [3] = Sender address (message creator's wallet address)
}
```

Used by `proveDelivery()`. The proof proves that an email with a specific recipient, from a specific domain (DKIM),
containing specific content, was actually sent. The recipient hash is salted with the sender's address to prevent
cross-user dictionary attacks. See [proof-structure.md](proof-structure.md) for details.

### User (Internal Storage)

```solidity
struct User {
  EncryptedString encryptedName; // FHE-encrypted display name (4 euint256 limbs, max 128 bytes)
  uint64 checkInPeriod; // Seconds user has to call ping()
  uint64 gracePeriod; // Seconds council can vote after check-in expires
  uint64 lastCheckIn; // Timestamp of last ping() or registration (also indicates registration)
  uint64 registeredOn; // Timestamp of initial registration
  bool deceased; // true if user marked deceased or council voted dead
  bool finalAlive; // true if council voted user alive (expires when the restarted check-in period lapses)
  Notifier notifier; // Who marked the user deceased (for 24h claim exclusivity)
  uint256 deposit; // ETH balance for funding delivery rewards
  Message[] messages; // Array of messages
}
```

Stored in `mapping(address => User) public users`.

### Message (Internal Storage)

```solidity
struct Message {
  EncryptedString recipientEmail; // FHE-encrypted email padded to MAX_EMAIL_BYTE_LEN
  euint128 _skShare; // FHE-encrypted AES key share (128-bit)
  bytes payload; // Encrypted message payload (client-side encrypted)
  uint64 createdAt; // Timestamp when message was created
  bool claimed; // true if claimer called claim()
  address claimedBy; // Address of the claimer (if claimed)
  uint64 claimedAt; // Timestamp when claim() was called (for delivery deadline)
  string publicMessage; // Plaintext public message visible to all
  bytes32 hash; // Keccak256 hash of all inputs (for deduplication)
  bool revoked; // true if owner revoked the message
  uint256 reward; // ETH reward for delivery proof (0 if none)
  bytes32[] recipientEmailHashes; // Poseidon hashes of each recipient email
  bytes32 deliveryCommitment; // Poseidon6(PackBytes(delivery package line)); see proof-structure.md
  uint256 provenRecipientsBitmap; // Bitmap: bit i set = recipient i proven
}
```

Stored in `User.messages[]` array.

### EncryptedString (Internal Storage)

```solidity
struct EncryptedString {
  euint256[] limbs; // Data padded to fixed length and split into 32-byte chunks,
  // each encrypted as euint256 (7 limbs for emails, 4 limbs for names)
  euint32 byteLen; // Original length (before padding), FHE-encrypted to prevent length leakage
}
```

Used for both recipient emails (7 limbs, MAX_EMAIL_BYTE_LEN=224) and user names (4 limbs, MAX_NAME_BYTE_LEN=128). The
`byteLen` field is FHE-encrypted (`euint32`) to prevent leaking the original string length, which would otherwise reveal
information about the email address or name.

### CouncilMember (Internal Storage)

```solidity
struct CouncilMember {
  address member; // Council member address
  uint64 joinedAt; // Timestamp when member was added
}
```

---

## Initialization & Upgradeability

### initialize()

```solidity
function initialize() public initializer
```

Initializes the contract for proxy deployment. Sets owner, enables UUPS, reentrancy guard, and FHE coprocessor config.
Called once during proxy deployment (typically via `ERC1967Proxy` or Hardhat deployment scripts).

**Access**: Anyone (but only once — enforced by `initializer` modifier)

**Parameters**: None

**Reverts**: N/A (reverts if called more than once)

**Emits**: (OpenZeppelin internal events)

**Notes**:

- This function replaces the constructor in upgradeable contracts.
- Sets `ZamaConfig.getEthereumCoprocessorConfig()` for the FHE runtime.
- Disabled initializers in constructor prevent reinitialization attacks.

---

### initializeV2()

```solidity
function initializeV2() public reinitializer(2)
```

Reinitializer for the v2 upgrade. Updates the FHE coprocessor configuration to FHEVM v0.9 standards. Must be called
after upgrading from v1 to v2.

**Access**: Anyone (but only during upgrade — enforced by `reinitializer(2)` modifier)

**Parameters**: None

**Reverts**: N/A

**Emits**: (Internal FHE configuration events)

**Notes**:

- Called during the upgrade process via the proxy admin.
- `reinitializer(2)` ensures this runs only once and only after `initialize()` has run.

---

### confidentialProtocolId()

```solidity
function confidentialProtocolId() public view returns (uint256)
```

Returns the FHEVM protocol ID from `ZamaConfig`. Useful for clients to determine which FHEVM version is active.

**Access**: Public (view)

**Parameters**: None

**Returns**: | Name | Type | Description | |------|------|-------------| | ``|`uint256` | Protocol ID (typically a large
number indicating FHEVM SDK version) |

**Reverts**: None

**Notes**:

- Deterministic return based on the active FHEVM SDK version.
- Used by frontends to verify compatibility with the contract's FHE runtime.

---

## User Lifecycle Management

### register (4 overloads)

#### register(bytes32[] nameLimbs, externalEuint32 nameByteLen, bytes nameInputProof, uint64 checkInPeriod, uint64 gracePeriod)

```solidity
function register(
    bytes32[] calldata nameLimbs,
    externalEuint32 nameByteLen,
    bytes calldata nameInputProof,
    uint64 checkInPeriod,
    uint64 gracePeriod
) external
```

Register a new user or update an existing user's settings with an FHE-encrypted name and custom periods.

**Access**: Anyone (but caller must not be deceased)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `nameLimbs` | `bytes32[]` | FHE-encrypted
name split into 32-byte limbs (4 limbs for MAX_NAME_BYTE_LEN=128 bytes) | | `nameByteLen` | `externalEuint32` |
FHE-encrypted original name length before padding (max 128 bytes) | | `nameInputProof` | `bytes` | FHE input proof for
name encryption | | `checkInPeriod` | `uint64` | Seconds between required check-ins (min 1 day, recommended 30 days) | |
`gracePeriod` | `uint64` | Seconds for council voting after check-in expires (min 1 day, recommended 7 days) |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"checkInPeriod too short"` | `checkInPeriod < 1 days` | |
`"gracePeriod too short"` | `gracePeriod < 1 days` | | `"name too long"` | `nameByteLen > 128` | | `"user is deceased"`
| Caller is marked deceased (cannot modify) | | `"check-in period expired"` | Attempting to update after check-in window
closed (new registration only) |

**Emits**:

- `UserRegistered(msg.sender, checkInPeriod, gracePeriod, registeredOn)` — if new user
- `UserUpdated(msg.sender, checkInPeriod, gracePeriod, registeredOn)` — if existing user
- `Ping(msg.sender, block.timestamp)` — always emitted to reset check-in timer

**Notes**:

- If user is already registered (has non-zero `lastCheckIn`), this updates settings instead of creating a new
  registration.
- Automatically calls `ping()` to reset the check-in timer.
- If user was previously voted `FinalAlive`, calling register/ping will reset that status.
- The name is stored as FHE-encrypted limbs (EncryptedString) for privacy. It is decrypted only by the owner or
  authorized claimers/council members via `FHE.allow()`.

#### register(uint64 checkInPeriod, uint64 gracePeriod)

```solidity
function register(uint64 checkInPeriod, uint64 gracePeriod) external
```

Register with custom periods but no name.

**Same as above without name parameters.**

---

#### register(bytes32[] nameLimbs, externalEuint32 nameByteLen, bytes nameInputProof)

```solidity
function register(
    bytes32[] calldata nameLimbs,
    externalEuint32 nameByteLen,
    bytes calldata nameInputProof
) external
```

Register with FHE-encrypted name but default periods (30 days check-in, 7 days grace).

**Same as the full overload with `checkInPeriod = 30 days` and `gracePeriod = 7 days`.**

---

#### register()

```solidity
function register() external
```

Register with no name and default periods (30 days check-in, 7 days grace).

**Same as the full overload without name parameters, `checkInPeriod = 30 days`, and `gracePeriod = 7 days`.**

---

### isRegistered()

```solidity
function isRegistered(address user) external view returns (bool)
```

Check if an address is registered.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address to check
|

**Returns**: | Name | Type | Description | |------|------|-------------| | ``|`bool`|`true` if user has called register
at least once |

**Reverts**: None

**Notes**:

- Returns `true` if `users[user].lastCheckIn != 0`.
- Does not check if user is alive, deceased, or in grace period.

---

### getEncryptedName()

```solidity
function getEncryptedName(address user) external view returns (euint256[] memory, euint32)
```

Get a user's FHE-encrypted display name.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address |

**Returns**: | Name | Type | Description | |------|------|-------------| |
``| `euint256[]` | FHE-encrypted name limbs (4 limbs, 32 bytes each) | | ``| `euint32` | FHE-encrypted original name
length before padding |

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | User has not registered |

**Notes**:

- Returns FHE handles that can only be decrypted by the owner or parties granted access via `FHE.allow()`.
- Council members and claimers are automatically granted access to name limbs.
- `nameByteLen` of 0 indicates no name was set.

---

### setEncryptedName()

```solidity
function setEncryptedName(
    bytes32[] calldata nameLimbs,
    externalEuint32 nameByteLen,
    bytes calldata nameInputProof
) external
```

Update the caller's FHE-encrypted display name.

**Access**: Only registered users (`msg.sender`)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `nameLimbs` | `bytes32[]` | FHE-encrypted
name split into 32-byte limbs (4 limbs for 128 bytes) | | `nameByteLen` | `externalEuint32` | FHE-encrypted original
name length before padding (max 128 bytes) | | `nameInputProof` | `bytes` | FHE input proof for name encryption |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | Caller has not registered | |
`"name too long"` | `nameByteLen > 128` |

**Emits**:

- `UserUpdated(msg.sender, checkInPeriod, gracePeriod, registeredOn)`

**Notes**:

- Does not reset the check-in timer (use `ping()` for that).
- Can be called while deceased or in grace period.
- Existing council members are automatically granted `FHE.allow()` on the new name limbs.

---

### getRegisteredOn()

```solidity
function getRegisteredOn(address user) external view returns (uint64)
```

Get when a user first registered.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address |

**Returns**: | Name | Type | Description | |------|------|-------------| | ``|`uint64` | Unix timestamp of registration
(never changes) |

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | User has not registered |

---

### getLastCheckIn()

```solidity
function getLastCheckIn(address user) external view returns (uint64)
```

Get the timestamp of the user's last check-in.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address |

**Returns**: | Name | Type | Description | |------|------|-------------| | ``|`uint64`| Unix timestamp of last`ping()`
or registration |

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | User has not registered |

**Notes**:

- Updated by `register()` and `ping()`.
- Used to compute check-in deadline: `lastCheckIn + checkInPeriod`.

---

### getDeceasedStatus()

```solidity
function getDeceasedStatus(address user) external view returns (bool)
```

Check if a user is marked deceased.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address |

**Returns**: | Name | Type | Description | |------|------|-------------| | ``|`bool`|`true` if user is marked deceased |

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | User has not registered |

**Notes**:

- Returns `true` after `markDeceased()` or council vote for death.
- Does not indicate grace period status — use `getUserState()` for full status.

---

### getNumberOfRegisteredUsers()

```solidity
function getNumberOfRegisteredUsers() external view returns (uint64)
```

Get the total count of registered users.

**Access**: Public (view)

**Parameters**: None

**Returns**: | Name | Type | Description | |------|------|-------------| | ``|`uint64` | Total users who have called
register at least once |

**Reverts**: None

---

### getNumberOfAddedMessages()

```solidity
function getNumberOfAddedMessages() external view returns (uint64)
```

Get the total count of messages added across all users.

**Access**: Public (view)

**Parameters**: None

**Returns**: | Name | Type | Description | |------|------|-------------| |
``|`uint64`| Total messages added via`addMessage()`or`addMessageWithReward()` |

**Reverts**: None

**Notes**:

- Includes revoked and claimed messages.
- Does not decrement when messages are revoked.

---

### ping()

```solidity
function ping() external
```

Reset the caller's check-in timer. Confirms the user is alive.

**Access**: Registered users only

**Parameters**: None

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | Caller has not registered | |
`"user marked deceased"` | Caller is already marked deceased |

**Emits**:

- `Ping(msg.sender, block.timestamp)`

**Notes**:

- Resets `lastCheckIn` to current block timestamp.
- Clears `finalAlive` status, returning user to normal liveness cycle.
- Resets grace vote if one is in progress.
- Can be called at any time (even before check-in period expires).

---

### getUserState()

```solidity
function getUserState(address user) external view returns (UserStatus status, uint64 graceSecondsLeft)
```

Get a user's current lifecycle status and remaining grace period.

**Access**: Public (view, but user must be registered)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address |

**Returns**: | Name | Type | Description | |------|------|-------------| | `status` | `UserStatus` | Current status
(Alive, Grace, Deceased, or FinalAlive) | | `graceSecondsLeft` | `uint64` | Remaining seconds in grace period (0 if not
in grace) |

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | User has not registered |

**Logic**:

```
1. If user.deceased = true         → return (Deceased, 0)
2. If user.finalAlive = true and now <= lastCheckIn + checkInPeriod → return (FinalAlive, 0)
3. If now <= lastCheckIn + checkInPeriod  → return (Alive, 0)
4. If now <= lastCheckIn + checkInPeriod + gracePeriod  → return (Grace, remaining)
5. Otherwise                       → return (Deceased, 0)
```

**Notes**:

- Status 5 (past grace, not yet marked deceased) still returns `Deceased` because the user is de facto deceased and
  claimable.
- `graceSecondsLeft` is computed as `graceEnd - now` if in grace, else 0.

---

### markDeceased()

```solidity
function markDeceased(address user) external
```

Mark a user as deceased after their check-in and grace periods have expired. Caller becomes the notifier with 24-hour
claim exclusivity.

**Access**: Anyone, but subject to requirements

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address to mark
deceased |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | User has not registered | |
`"user already deceased"` | User is already marked deceased | | `"not timed out"` |
`now <= lastCheckIn + checkInPeriod + gracePeriod` |

**Emits**:

- `Deceased(user, block.timestamp, msg.sender)`

**Notes**:

- Caller (notifier) has exclusive claim access for 24 hours via `claim()`, unless the caller is a council member of
  `user`: then no notifier is recorded (`address(0)`) and no exclusivity window applies. The same holds for a council
  majority-dead decision.
- After 24 hours, anyone can claim.
- Setting `user.deceased = true` allows messages to be claimed.
- The caller becomes the `notifier` for `user.notifier.notifierAddress`.

---

## Message Management

### addMessage (2 overloads)

#### addMessage(externalEuint256[] limbs, externalEuint32 emailByteLen, externalEuint128 encSkShare, bytes payload, bytes inputProof)

```solidity
function addMessage(
    externalEuint256[] calldata limbs,
    externalEuint32 emailByteLen,
    externalEuint128 encSkShare,
    bytes calldata payload,
    bytes calldata inputProof
) external returns (uint256 index)
```

Add a message without a public message component.

**Access**: Registered users only

**Parameters**: | Name | Type | Description | |------|------|-------------| | `limbs` | `externalEuint256[]` |
FHE-encrypted email split into 32-byte chunks (7 limbs for 224 bytes) | | `emailByteLen` | `externalEuint32` |
FHE-encrypted original email length before padding | | `encSkShare` | `externalEuint128` | FHE-encrypted AES key share
(128-bit) | | `payload` | `bytes` | Encrypted message payload (AES-encrypted client-side) | | `inputProof` | `bytes` |
FHE input proof for encryption verification |

**Returns**: | Name | Type | Description | |------|------|-------------| | `index` | `uint256` | Index of the newly
added message in `users[msg.sender].messages[]` |

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | Caller has not registered | | `"email len=0"`
| `emailByteLen == 0` | | `"email too long"` | `emailByteLen > MAX_EMAIL_BYTE_LEN` (224) | | `"no limbs"` |
`limbs.length == 0` | | `"bad payload size"` | `payload.length == 0` | | `"payload too long"` |
`payload.length > MAX_PAYLOAD_BYTE_LEN` (10 KB) | | `"limbs must match padded length"` | `limbs.length != 7` (for
224-byte padding) |

**Emits**:

- `MessageAdded(msg.sender, index)`

**Notes**:

- Email must be padded to exactly `MAX_EMAIL_BYTE_LEN` (224 bytes) before encryption to prevent length leakage.
- `emailByteLen` stores the original length for trimming padding during decryption.
- FHE limbs are granted to `msg.sender` via `FHE.allow()`.
- Computes and stores a Keccak256 hash of all inputs for deduplication.
- No reward attached. Use `addMessageWithReward()` for incentivized delivery.

---

#### addMessage(externalEuint256[] limbs, externalEuint32 emailByteLen, externalEuint128 encSkShare, bytes payload, bytes inputProof, string publicMessage)

```solidity
function addMessage(
    externalEuint256[] calldata limbs,
    externalEuint32 emailByteLen,
    externalEuint128 encSkShare,
    bytes calldata payload,
    bytes calldata inputProof,
    string calldata publicMessage
) external returns (uint256 index)
```

Add a message with an optional public message.

**Same as above with the addition of:**

**Parameters**: | Name | Type | Description | |------|------|-------------| | `publicMessage` | `string` | Plaintext
message visible to all (e.g., "Dear loved ones, ...") |

**Notes**:

- `publicMessage` is stored in cleartext on-chain.
- Useful for personal notes, context, or instructions.
- Can be empty string.

---

### addMessageWithReward()

```solidity
function addMessageWithReward(
    externalEuint256[] calldata limbs,
    externalEuint32 emailByteLen,
    externalEuint128 encSkShare,
    bytes calldata payload,
    bytes calldata inputProof,
    string calldata publicMessage,
    bytes32[] calldata recipientEmailHashes,
    bytes32 deliveryCommitment
) external payable returns (uint256 index)
```

Add a message with an ETH reward for delivery proof via zk-email.

**Access**: Registered users only, with ETH payment

**Parameters**: | Name | Type | Description | |------|------|-------------| | `limbs` | `externalEuint256[]` |
FHE-encrypted email (7 limbs) | | `emailByteLen` | `externalEuint32` | FHE-encrypted original email length | |
`encSkShare` | `externalEuint128` | FHE-encrypted key share | | `payload` | `bytes` | Encrypted payload | | `inputProof`
| `bytes` | FHE input proof | | `publicMessage` | `string` | Plaintext public message | | `recipientEmailHashes` |
`bytes32[]` | Salted Poseidon hashes of each recipient email: `Poseidon(PackBytes(email), senderAddress)` (for
multi-recipient support) | | `deliveryCommitment` | `bytes32` | Commitment to the delivery package the claimer must
email (see Notes) |

**Returns**: | Name | Type | Description | |------|------|-------------| | `index` | `uint256` | Index of newly added
message |

**Value Sent** (`msg.value`): ETH amount as reward (must be > 0)

**Reverts**: | Error | Reason | |-------|--------| | `"must include reward"` | `msg.value == 0` | |
`"must have at least one recipient"` | `recipientEmailHashes.length == 0` | | `"too many recipients"` |
`recipientEmailHashes.length > 20` | | (plus all reverts from `addMessage()`) | Email and payload validation |

**Emits**:

- `MessageAdded(msg.sender, index)`

**Notes**:

- Caller must send ETH via `msg.value` (payable function).
- `recipientEmailHashes` should be salted Poseidon hashes: `Poseidon(PackBytes(email), senderAddress)` where
  `senderAddress` is `msg.sender`. The salt prevents dictionary attacks across users.
- `deliveryCommitment = Poseidon6(PackBytes("Farewell-Package: v1:<sender>:<index>:<s>:<keccak256(payload)>:<enc>:<kdf>"))`,
  computed client-side by the sender, who knows the key share `s`. `index` is `messageCount(msg.sender)` at the time of
  the call. Because the package contains `s`, a delivery proof implies that `s` was emailed; because `s` is uniform, the
  commitment reveals nothing about the plaintext. See [proof-structure.md](proof-structure.md).
- Reward is locked in contract until `claimReward()` is called (after all recipients proven).
- Max 20 recipients (`MAX_RECIPIENTS`) to prevent state bloat. Bitmap tracking via `provenRecipientsBitmap`.

---

### addMessageWithConfidentialReward()

```solidity
function addMessageWithConfidentialReward(
    externalEuint256[] calldata limbs,
    externalEuint32 encEmailByteLen,
    externalEuint128 encSkShare,
    bytes calldata payload,
    bytes calldata inputProof,
    string calldata publicMessage,
    string calldata cryptoScheme,
    bytes32[] calldata recipientEmailHashes,
    bytes32 deliveryCommitment,
    address cToken,
    externalEuint64 encAmount,
    bytes calldata rewardInputProof
) external returns (uint256 index)
```

Add a message whose delivery reward is paid in an ERC-7984 confidential token (Zama's cUSDT/cUSDC, which are
OpenZeppelin `ERC7984ERC20Wrapper` tokens). The amount stays encrypted on-chain.

**Access**: Registered users only (no `msg.value`)

**Parameters** (in addition to those of `addMessageWithReward()`):

| Name               | Type              | Description                                                                        |
| ------------------ | ----------------- | ---------------------------------------------------------------------------------- |
| `cToken`           | `address`         | Whitelisted ERC-7984 token (`setAllowedRewardToken`)                               |
| `encAmount`        | `externalEuint64` | Encrypted reward amount (token units, 6 decimals for cUSDT/cUSDC)                  |
| `rewardInputProof` | `bytes`           | Input proof for `encAmount`, separate from `inputProof`, bound to `(core, sender)` |

**Prerequisite**: the sender has made the core an operator on the token, `cToken.setOperator(coreAddress, until)` with
`until` a `uint48` timestamp in the future (the operator approval replaces the ERC-20 `approve`).
`cToken.isOperator(sender, coreAddress)` tells whether it is still valid.

**Reverts**: `TokenNotAllowed` (token not whitelisted), `MustHaveRecipient`, `TooManyRecipients`, the token's
`ERC7984UnauthorizedSpender(sender, core)` when the core is not (or no longer) an operator, plus all reverts from
`addMessage()`.

**Emits**: `MessageAdded(msg.sender, index)`; the token emits `ConfidentialTransfer(sender, core, transferred)`.

**Notes**:

- The core decrypts nothing. It calls `cToken.confidentialTransferFrom(sender, core, amount)` after granting the token
  transient ACL access to `amount`. ERC-7984 does not revert on an insufficient balance: it moves **zero** and returns
  the amount actually transferred. The core stores that returned handle as the reward (`getEncryptedReward()`), never
  the requested amount. A message funded beyond the sender's balance therefore carries a reward of 0, which is what the
  claimer is paid and what a revoke or an edit refunds.
- ACL on the locked amount: the core (`allowThis`), the sender (`allow`, to display it), and the claimer from `claim()`
  on, so that a claimer can check the reward before doing the delivery work. The amount is never made public, except by
  `claimRewardUnshielded()`.
- `getMessageRewardInfo()` returns `reward = 0`, `rewardType = ConfidentialErc20` (3) and `rewardToken = cToken`.
- Revoke and edit refund the locked amount with `cToken.confidentialTransfer(sender, amount)`.
- Accepted as the inner call of `addMessageWithDelivery()` (one wallet confirmation for the message, the reward and the
  delivery mode).
- There is no passphrase-hint overload.

---

### messageCount()

```solidity
function messageCount(address user) external view returns (uint256)
```

Get the number of messages stored by a user.

**Access**: Public (view), user must be registered

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address |

**Returns**: | Name | Type | Description | |------|------|-------------| |
``|`uint256`| Length of`users[user].messages[]` array |

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | User has not registered |

---

### editMessage()

```solidity
function editMessage(
    uint256 index,
    externalEuint256[] calldata limbs,
    externalEuint32 emailByteLen,
    externalEuint128 encSkShare,
    bytes calldata payload,
    bytes calldata inputProof,
    string calldata publicMessage
) external
```

Edit an unclaimed, unrevoked message (owner only).

**Access**: Message owner only

**Parameters**: | Name | Type | Description | |------|------|-------------| | `index` | `uint256` | Message index in
`users[msg.sender].messages[]` | | `limbs` | `externalEuint256[]` | New FHE-encrypted email | | `emailByteLen` |
`externalEuint32` | FHE-encrypted new email length | | `encSkShare` | `externalEuint128` | New FHE-encrypted key share |
| `payload` | `bytes` | New encrypted payload | | `inputProof` | `bytes` | FHE input proof | | `publicMessage` |
`string` | New public message |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | Caller has not registered | |
`"user is deceased"` | Caller is marked deceased | | `"invalid index"` | `index >= users[msg.sender].messages.length` |
| `"cannot edit revoked message"` | Message is already revoked | | `"cannot edit claimed message"` | Message has been
claimed | | (plus email/payload validation) | Same as `addMessage()` |

**Emits**:

- `MessageEdited(msg.sender, index)`

**Notes**:

- All message fields are replaced (no partial updates).
- Cannot edit after claim (claimer has FHE access to old data).
- Cannot edit revoked messages.
- Recomputes message hash (old hash marked invalid, new one marked valid).

---

### revokeMessage()

```solidity
function revokeMessage(uint256 index) external nonReentrant
```

Revoke an unclaimed message and refund any attached reward.

**Access**: Message owner only, nonReentrant

**Parameters**: | Name | Type | Description | |------|------|-------------| | `index` | `uint256` | Message index |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | Caller has not registered | |
`"user is deceased"` | Caller is deceased | | `"invalid index"` | `index >= users[msg.sender].messages.length` | |
`"already revoked"` | Message is already revoked | | `"cannot revoke claimed message"` | Message has been claimed | |
`"ETH transfer failed"` | Refund failed |

**Emits**:

- `MessageRevoked(msg.sender, index)`

**Notes**:

- Refunds any ETH reward attached to the message.
- Cannot revoke after claim.
- Sets `message.revoked = true`, preventing future claims.
- Nonreentrant to prevent double-refunds via callbacks.

---

### computeMessageHash()

```solidity
function computeMessageHash(
    externalEuint256[] calldata limbs,
    externalEuint32 emailByteLen,
    externalEuint128 encSkShare,
    bytes calldata payload,
    string calldata publicMessage
) external pure returns (bytes32)
```

Compute the Keccak256 hash of message inputs without adding the message.

**Access**: Public (pure)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `limbs` | `externalEuint256[]` | Message
limbs | | `emailByteLen` | `externalEuint32` | FHE-encrypted email length | | `encSkShare` | `externalEuint128` |
Encrypted key share | | `payload` | `bytes` | Message payload | | `publicMessage` | `string` | Public message |

**Returns**: | Name | Type | Description | |------|------|-------------| | ``|`bytes32` | Keccak256 hash of
abi.encode(all inputs) |

**Reverts**: None

**Notes**:

- Useful for checking if a message with identical inputs already exists.
- Same hash computation as used internally in `addMessage()`.
- Pure function — no state changes.

---

## Message Claiming & Delivery

### claim()

```solidity
function claim(address user, uint256 index) external
```

Claim a message for delivery. Grants FHE decryption access to the claimer.

**Access**: Anyone, but user must be deceased

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | Deceased user address
| | `index` | `uint256` | Message index |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"not deliverable"` | User is not deceased | | `"invalid index"` |
`index >= users[user].messages.length` | | `"still exclusive for the notifier"` | Within 24 hours of marking deceased
and caller is not notifier | | `"message was revoked"` | Message was revoked by owner | | `"already claimed"` | Message
already claimed |

**Emits**:

- `Claimed(user, index, msg.sender)`

**Notes**:

- Notifier (who called `markDeceased()`) has exclusive claim access for 24 hours.
- After 24 hours, anyone can claim the same message.
- Records `claimedAt = block.timestamp` for the delivery deadline. If the claimer does not complete delivery proofs
  within `DELIVERY_DEADLINE` (72 hours), anyone can call `resetClaim()` to unclaim the message.
- Grants FHE decryption access via `FHE.allow()` to `msg.sender` for the email, key share, and sender's encrypted name
  limbs.
- Once claimed, message cannot be edited or revoked.
- Only one claimer per message (first to claim wins, unless reset via `resetClaim()`).

---

### resetClaim()

```solidity
function resetClaim(address user, uint256 index) external
```

Reset a claimed message after the delivery deadline has expired. This unclaims the message so a new claimer can claim
it.

**Access**: Anyone, but subject to requirements

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | Deceased user address
| | `index` | `uint256` | Message index |

**Returns**: None

**Reverts**:

| Error                             | Reason                                                                                                                                                                                                         |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `"not deliverable"`               | User is not deceased                                                                                                                                                                                           |
| `"invalid index"`                 | `index >= users[user].messages.length`                                                                                                                                                                         |
| `"message was revoked"`           | Message was revoked by owner                                                                                                                                                                                   |
| `"message not claimed"`           | Message has not been claimed                                                                                                                                                                                   |
| `"delivery deadline not expired"` | `block.timestamp < claimedAt + DELIVERY_DEADLINE`                                                                                                                                                              |
| `DeliveryAlreadyProven`           | Delivery is proven for the message's mode: every recipient proven via zk.email (Passive), a signed receipt (SemiPassive) or an acknowledgement (Active). The message stays open through `claimForRedelivery()` |

**Emits**:

- `ClaimReset(user, index, previousClaimer)`

**Notes**:

- Resets `claimed = false`, `claimedBy = address(0)`, and `claimedAt = 0`.
- For rewarded messages with partial proofs, also clears `provenRecipientsBitmap`, so the next claimer must prove every
  recipient itself and cannot collect the reward on the previous claimer's proofs.
- Implemented in `FarewellExtension` and reached through the core's fallback (keeps the core under the EIP-170 size
  limit).
- The delivery deadline is `DELIVERY_DEADLINE` (72 hours) from `claimedAt`.
- After reset, the message can be claimed again by any eligible party (subject to normal notifier exclusivity rules).
- Prevents a claimer from indefinitely holding a message without completing delivery proofs.
- Does NOT revoke FHE decryption access previously granted via `FHE.allow()` (FHE permissions are permanent).

---

### retrieve()

```solidity
function retrieve(address owner, uint256 index) external view returns (
    euint128 skShare,
    euint256[] memory encodedRecipientEmail,
    euint32 emailByteLen,
    bytes memory payload,
    string memory publicMessage,
    bytes32 hash,
    euint256[] memory nameLimbs,
    euint32 nameByteLen
)
```

Retrieve message data. FHE handles are returned but can only be decrypted by authorized parties.

**Access**: Public (view), subject to authorization

**Parameters**: | Name | Type | Description | |------|------|-------------| | `owner` | `address` | Message owner
address | | `index` | `uint256` | Message index |

**Returns**: | Name | Type | Description | |------|------|-------------| | `skShare` | `euint128` | FHE-encrypted key
share (decryptable only by owner or approved claimer) | | `encodedRecipientEmail` | `euint256[]` | FHE-encrypted email
limbs | | `emailByteLen` | `euint32` | FHE-encrypted original email length (decrypt to trim padding) | | `payload` |
`bytes` | Encrypted payload (AES-encrypted client-side) | | `publicMessage` | `string` | Plaintext public message | |
`hash` | `bytes32` | Keccak256 hash of original inputs | | `nameLimbs` | `euint256[]` | FHE-encrypted sender name limbs
(4 limbs) | | `nameByteLen` | `euint32` | FHE-encrypted original sender name length before padding |

**Reverts**: | Error | Reason | |-------|--------| | `"invalid index"` | `index >= users[owner].messages.length` | |
`"message was revoked"` | Message is revoked | | `"owner not deceased"` | Non-owner trying to retrieve from alive user |
| `"message not claimed"` | Non-owner trying to retrieve before claim | | `"not claimant"` | Non-owner, not the claimer
|

**Access Rules**:

- Owner (`msg.sender == owner`) — can retrieve anytime
- Non-owner — must satisfy:
  1. Owner is deceased
  2. Message has been claimed
  3. Caller is the claimer

**Notes**:

- FHE-encrypted fields can only be decrypted if `FHE.allow()` permissions were granted via `claim()`.
- `payload` is plaintext on-chain (already encrypted client-side), so no permission check needed.
- Returns copies of encrypted data to memory (view function does not modify state).

---

## ZK-Email Proof & Delivery

### proveDelivery()

```solidity
function proveDelivery(
    address user,
    uint256 messageIndex,
    uint256 recipientIndex,
    ZkEmailProof calldata proof
) external
```

Submit a zk-email proof for one recipient. Can be called multiple times for multi-recipient messages.

**Access**: Message claimer only

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | Deceased user address
| | `messageIndex` | `uint256` | Message index | | `recipientIndex` | `uint256` | Index within
`message.recipientEmailHashes[]` (0-based) | | `proof` | `ZkEmailProof` | Groth16 zk-email proof (pA, pB, pC,
publicSignals) |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"user not deceased"` | User is not deceased | |
`"message not claimed"` | Message has not been claimed | | `"not the claimer"` | Caller is not the message claimer | |
`"invalid recipient"` | `recipientIndex >= message.recipientEmailHashes.length` | | `"already proven"` | Recipient
already proven (bitmap bit already set) | | `"invalid proof"` | Proof verification failed | |
`"verifier not configured"` | `zkEmailVerifier` address not set by owner |

**Emits**:

- `DeliveryProven(user, messageIndex, recipientIndex, msg.sender)`

**Proof Verification Logic**:

1. Check `proof.publicSignals[0]` (salted Poseidon email hash) matches `message.recipientEmailHashes[recipientIndex]`
2. Check `proof.publicSignals[1]` (DKIM key hash) is in trusted set
3. Check `proof.publicSignals[2]` (delivery commitment of the package line in the email body) matches
   `message.deliveryCommitment`
4. Check `proof.publicSignals[3]` (sender address) matches the message owner
5. Verify Groth16 proof via `zkEmailVerifier.verifyProof()`

**Notes**:

- Claimer proves that an email was actually sent to the intended recipient, from a trusted domain, with the correct
  content.
- Bitmap tracking allows up to 256 recipients per message.
- For single-recipient messages, this function must be called exactly once before `claimReward()`.
- See [proof-structure.md](proof-structure.md) for circuit details.

---

### claimReward()

```solidity
function claimReward(address user, uint256 messageIndex) external nonReentrant
```

Claim the reward once delivery is proven in the message's delivery mode (zk.email proofs for every recipient in Passive
mode, the acknowledgement in Active mode, the signed receipt in SemiPassive mode). Routes by `rewardType`: ETH transfer,
ERC-20 `safeTransfer`, or ERC-7984 `confidentialTransfer` of the locked encrypted amount to the claimer.

**Access**: Message claimer only, nonReentrant

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | Deceased user address
| | `messageIndex` | `uint256` | Message index |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"user not deceased"` | User is not deceased | | `"invalid index"`
| `messageIndex >= users[user].messages.length` | | `"message not claimed"` | Message has not been claimed | |
`"not the claimer"` | Caller is not the message claimer | | `"no reward"` | Message has no reward attached (reward == 0)
| | `"not all recipients proven"` | Not all recipients have submitted proofs | | `"already claimed"` | Reward already
claimed (double-claim protection) | | `"ETH transfer failed"` | ETH transfer to claimer failed |

**Emits**:

- `RewardClaimed(user, messageIndex, msg.sender, rewardAmount)`

**Notes**:

- Requires all recipients to have submitted proofs (bitmap fully populated).
- For single-recipient messages, 1 proof required.
- For N-recipient messages, N proofs required (one per `proveDelivery()` call).
- Double-claim protection via hash: `keccak256(abi.encode(user, messageIndex))`.
- Transfers ETH to caller via `call{}` (low-level, not `transfer()`).
- Nonreentrant to prevent reentrancy attacks during ETH transfer.
- Confidential rewards emit `ConfidentialRewardClaimed(user, messageIndex, msg.sender, token, true)` instead. The
  claimer receives cTokens, which it can unwrap itself (`unwrap` then `finalizeUnwrap` on the token), or it can use
  `claimRewardUnshielded()` instead of this function.

---

### claimRewardUnshielded()

```solidity
function claimRewardUnshielded(address user, uint256 messageIndex) external nonReentrant returns (bytes32 unwrapRequestId)
```

Claim a confidential reward as the underlying ERC-20 (for `ERC7984ERC20Wrapper` tokens such as cUSDT/cUSDC). Same checks
and double-claim protection as `claimReward()`; reverts with `InvalidRewardType` for other reward types.

The core calls `cToken.unwrap(core, msg.sender, amount)`: the wrapper burns the locked amount from the core, makes the
burnt amount publicly decryptable and records `msg.sender` as the receiver of the request. To release the ERC-20, anyone
calls on the token `finalizeUnwrap(unwrapRequestId, cleartextAmount, decryptionProof)`, with the public decryption of
the `unwrapRequestId` handle obtained from the relayer (`publicDecrypt([unwrapRequestId])`). The token transfers
`cleartextAmount * rate()` underlying tokens to the claimer. `unwrapRequestId` is returned and is also in the token's
`UnwrapRequested(receiver, unwrapRequestId, amount)` event.

**Emits**: `ConfidentialRewardClaimed(user, messageIndex, msg.sender, token, false)`.

**Notes**: this reveals the reward amount publicly (it is the cleartext of the unwrap). The previous two-step design
(`executeUnshieldedClaim`, paying the ERC-20 from the core's own balance, which never held any) is removed.

---

### getMessageRewardInfo()

```solidity
function getMessageRewardInfo(address user, uint256 messageIndex) external view returns (
    uint256 reward,
    uint256 numRecipients,
    uint256 provenRecipientsBitmap,
    bytes32 deliveryCommitment,
    address rewardToken,
    RewardType rewardType
)
```

Get reward amount, recipient count, proof bitmap, delivery commitment, and reward token/type for a message.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address | |
`messageIndex` | `uint256` | Message index |

**Returns**: | Name | Type | Description | |------|------|-------------| | `reward` | `uint256` | ETH reward amount (0
if no reward) | | `numRecipients` | `uint256` | Number of recipient hashes | | `provenRecipientsBitmap` | `uint256` |
Bitmap: bit i set = recipient i proven | | `deliveryCommitment` | `bytes32` | Poseidon commitment to the delivery
package |

**Reverts**: | Error | Reason | |-------|--------| | `"invalid index"` | `messageIndex >= users[user].messages.length` |

**Notes**:

- Useful for monitoring delivery progress.
- Bitmap can be decoded: `(bitmap & (1 << i)) != 0` means recipient i proven.

---

### getEncryptedReward()

```solidity
function getEncryptedReward(address user, uint256 messageIndex) external view returns (euint64)
```

Handle of the encrypted reward locked for a confidential-reward message: the amount actually transferred at the add (0
if the sender's balance was insufficient). The sender can user-decrypt it from the add on, the claimer from `claim()` on
(the contract address for the decryption request is the core). It is the zero handle for other reward types and after
the reward has been paid out or refunded. Reverts with `InvalidIndex`.

---

### getRecipientEmailHash()

```solidity
function getRecipientEmailHash(address user, uint256 messageIndex, uint256 recipientIndex) external view returns (bytes32)
```

Get the Poseidon hash of a specific recipient email.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address | |
`messageIndex` | `uint256` | Message index | | `recipientIndex` | `uint256` | Recipient index (0-based) |

**Returns**: | Name | Type | Description | |------|------|-------------| |
``|`bytes32`| Salted Poseidon hash of the recipient email:`Poseidon(PackBytes(email), senderAddress)` |

**Reverts**: | Error | Reason | |-------|--------| | `"invalid index"` | `messageIndex >= users[user].messages.length` |
| `"invalid recipient"` | `recipientIndex >= message.recipientEmailHashes.length` |

---

### calculateReward()

```solidity
function calculateReward(address user, uint256 messageIndex) public view returns (uint256)
```

Calculate the reward for a message based on payload size and deposit.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address | |
`messageIndex` | `uint256` | Message index |

**Returns**: | Name | Type | Description | |------|------|-------------| | ``|`uint256` | Calculated reward amount in
Wei |

**Reverts**: | Error | Reason | |-------|--------| | `"invalid index"` | `messageIndex >= users[user].messages.length` |

**Calculation**:

```
payloadSizeKB = ceil(payload.length / 1024)
reward = BASE_REWARD + (payloadSizeKB * REWARD_PER_KB)
if reward > user.deposit:
    reward = user.deposit  // Cap at deposit
```

**Notes**:

- Base reward is 0.01 ETH.
- Additional 0.005 ETH per KB of payload.
- Capped at user's deposit balance.
- Used as a reference; actual reward comes from `addMessageWithReward()`.

---

## Delivery Modes & Recipient Acknowledgement

Each message has a delivery mode, chosen by the sender. A delivery proof counts for the reward only if it matches the
mode.

| Mode          | Value | Proof path                                                                                                         |
| ------------- | ----- | ------------------------------------------------------------------------------------------------------------------ |
| `Passive`     | 0     | Proof of hand-off to the recipient's mail server: zk.email `proveDelivery()`. Default for every message.           |
| `SemiPassive` | 1     | Receipt signed by a key the recipient registered with the sender: `releaseReceiptSalt()` + `proveSignedReceipt()`. |
| `Active`      | 2     | FHE recipient acknowledgement: `acknowledgeReceipt()` + `resolveAcknowledgement()`.                                |

`proveDelivery()` reverts with `WrongDeliveryMode` unless the mode is `Passive`, `proveSignedReceipt()` unless it is
`SemiPassive`, `acknowledgeReceipt()` unless it is `Active`. `claimReward()`/`claimRewardUnshielded()` require the proof
of the message's own mode (`NotAllRecipientsProven` otherwise). Once delivery is proven, `resetClaim()` reverts with
`DeliveryAlreadyProven`, and the message is open to any address for re-delivery without reward (`claimForRedelivery()`).

**Nothing here gates access to the message.** `claim()` and `retrieve()` do not read the delivery state: the claimer
always gets `s` and the recipient always decrypts with `s'`. A pending guess times out (`ACK_PENDING_TIMEOUT = 6 hours`)
and can be cleared by anyone; the acknowledgement cooldown never applies to `claim()` or `resetClaim()`.

**Acknowledgement secret (Active).** `a = SHAKE128("farewell-ack-v1" || sk)[0..16)`, read as a 128-bit big-endian
integer, where `sk` is the 16-byte AES key (`s XOR s'`). The sender stores it encrypted (`euint128`, ACL: contract and
sender). It is never public in clear; only the boolean `FHE.eq(a, guess)` is publicly decrypted.

**Receipt commitment (SemiPassive).** The sender picks a random 128-bit salt `psi` and stores
`theta = keccak256(abi.encode(uint256(psi), recipient))` in clear, where `recipient` is the Ethereum address of the
recipient's receipt key, and `psi` as an `euint128` (ACL: contract and sender). One commitment per message: all
recipients share `sk`, and a per-recipient salt would not fit the FHE input budget of the add call. `theta` hides the
recipient's address until the proof, which reveals `psi` and the address.

### addMessageWithDelivery()

```solidity
function addMessageWithDelivery(bytes calldata addCall, DeliveryMode mode, bytes32 recipientCommitment,
    externalEuint128 encSecret, bytes calldata inputProof) external payable returns (uint256 index)
```

Adds a message and sets its delivery mode in one transaction. `addCall` is the ABI-encoded call of one of the core add
functions (`addMessage`, both overloads; `addMessageWithReward`, both overloads; `addMessageWithConfidentialReward`);
any other selector reverts with `InvalidAddCall`. The extension delegatecalls the core with `addCall`, so the add keeps
its own checks, `msg.sender` and `msg.value` (rewards are funded as with the direct call), and any revert is bubbled.
The delivery arguments are those of `setDeliveryMode()`. `encSecret` needs its own input proof, because the message
input already uses most of the 2048-bit limit of one proof. Both proofs are bound to `(core address, sender)`.

### setDeliveryMode()

```solidity
function setDeliveryMode(uint256 index, DeliveryMode mode, bytes32 recipientCommitment,
    externalEuint128 encSecret, bytes calldata inputProof) external
```

For existing messages. Sender only, same rules as `editMessage()` (alive, message not claimed or revoked). `Active`:
`encSecret` is the encrypted `a`, bound to the current message hash (after `editMessage()` it is stale and must be set
again); `recipientCommitment` is ignored. `SemiPassive`: `recipientCommitment` is `theta` (`ReceiptNotSet` if zero) and
`encSecret` is `psi`. `Passive`: pass `bytes32(0)`, `bytes32(0)` and `0x`. Emits `DeliveryModeSet`.

### acknowledgeReceipt()

```solidity
function acknowledgeReceipt(address user, uint256 index, externalEuint128 encGuess, bytes calldata inputProof) external
```

Requires: user deceased, message claimed and not revoked, `msg.sender` is the claimer of record (`NotClaimant`
otherwise), mode `Active`, a current secret, not yet acknowledged, no pending guess (a pending guess older than
`ACK_PENDING_TIMEOUT` is cleared first). Guesses come in batches of `MAX_ACK_ATTEMPTS = 3`; the third guess of a batch
starts a cooldown of `ACK_COOLDOWN = 24 hours`, after which a new batch opens (`AckCooldown` before). Within the 72-hour
delivery deadline a claimer thus has three batches (up to 9 guesses), enough for a recipient who mistyped `s'`, while
the KMS load of one claim stays bounded; the 128-bit `a` cannot be guessed online in either case. The batch counter and
the cooldown restart when `resetClaim()` frees the message. The input proof is bound to `(contract, msg.sender)`: the
recipient, who needs no wallet, encrypts `a` for the claimer's address and hands the encrypted input to the claimer, who
submits it. Restricting the submitter to the claimer prevents third parties from burning the attempts of a claim. Marks
`FHE.eq(a, guess)` publicly decryptable and emits `AcknowledgementSubmitted(user, index, submitter, attemptInBatch)`.

### resolveAcknowledgement()

```solidity
function resolveAcknowledgement(address user, uint256 index, bool matched, bytes calldata decryptionProof) external
```

Anyone may call with the KMS public decryption of the pending handle (`getDeliveryStatus().pendingHandle`), verified by
`FHE.checkSignatures`. On `matched == true` the message is acknowledged and emits
`RecipientAcknowledged(user, index, claimedBy)`. Otherwise emits `AcknowledgementRejected`. A guess cleared by the
timeout cannot be resolved later (`DecryptionNotRequested`).

### expireAcknowledgement()

```solidity
function expireAcknowledgement(address user, uint256 index) external
```

Anyone may clear a guess pending for more than `ACK_PENDING_TIMEOUT` (6 hours). It counts as a failed attempt. Emits
`AcknowledgementExpired`. Reverts with `DecryptionNotRequested` if nothing is pending and `AckNotExpired` before the
timeout. `resetClaim()` and `acknowledgeReceipt()` clear a stale guess the same way, so a KMS that never answers cannot
block a reset: `resetClaim()` reverts with `AckDecryptionPending` only during the first 6 hours of a guess.

### releaseReceiptSalt()

```solidity
function releaseReceiptSalt(address user, uint256 index) external
```

Anyone may call once the message is claimed (`MessageNotClaimed` before; `WrongDeliveryMode` unless `SemiPassive`).
Grants the claimer of record decryption access to `psi` (`getReceiptCommitment().salt`). The core's `claim()` is
size-bound, so the release is a separate call; after a reset and a new claim it is called again for the new claimer.

### receiptDigest() / proveSignedReceipt()

```solidity
function receiptDigest(address user, uint256 index, address claimer) external view returns (bytes32)
function proveSignedReceipt(address user, uint256 index, address recipient, uint128 psi, bytes calldata signature) external
```

The receipt is EIP-712 typed data (`eth_signTypedData_v4`):

```
domain: { name: "Farewell", version: "1", chainId, verifyingContract: <core address> }
Receipt(address owner,uint256 messageIndex,bytes32 commitment,address claimer)
```

with `owner` the sender, `commitment` the stored `theta`, `claimer` the claimer of record. EIP-712 rather than EIP-191
because wallets display the fields and the domain binds chain and contract. The recipient signs; the claimer submits
`(recipient, psi, signature)`. The contract checks `keccak256(abi.encode(uint256(psi), recipient)) == theta`, a 65-byte
low-s signature (EIP-2), and that `ecrecover(receiptDigest(user, index, msg.sender))` is `recipient`; otherwise
`InvalidReceipt`. A receipt cannot be replayed on another chain, contract, message or by another claimer. On success
emits `ReceiptProven(user, index, claimer, recipient)`. Callable only by the claimer of record (`NotClaimant`), once
(`AlreadyProven`).

### getDeliveryStatus() / getReceiptCommitment()

```solidity
function getDeliveryStatus(address user, uint256 index) external view
    returns (DeliveryMode mode, bool ackSet, uint8 attempts, bool pending, bytes32 pendingHandle,
             bool delivered, address claimer, uint64 cooldownEnd, uint64 pendingSince)
function getReceiptCommitment(address user, uint256 index) external view returns (bytes32 commitment, euint128 salt)
```

`attempts` counts the guesses of the current batch; `delivered` is true once the mode's own proof succeeded
(acknowledgement or signed receipt); `claimer` is the claimer of record (`address(0)` if unclaimed); `cooldownEnd` is
when a new batch may start (0 if none); `pendingSince` is the submission time of the pending guess.

### claimForRedelivery() / retrieveForRedelivery() / getRedeliveryStatus()

```solidity
function claimForRedelivery(address user, uint256 index) external
function retrieveForRedelivery(address owner, uint256 index) external view
    returns (euint128 skShare, euint256[] memory encodedRecipientEmail, euint32 emailByteLen, bytes memory payload,
             string memory publicMessage, bytes32 hash, string memory cryptoScheme, euint256[] memory hintLimbs,
             euint32 hintByteLen, euint256[] memory nameLimbs, euint32 nameByteLen)
function getRedeliveryStatus(address user, uint256 index, address account) external view
    returns (bool open, bool granted)
```

**Open re-delivery.** A proven delivery blocks `resetClaim()`, so without this entry point a claimer who submits a proof
without delivering (for example a zk.email proof of a message whose SMTP envelope differs from its `To` header) could
bury the message. Once delivery is proven, any address may obtain what `claim()` releases and deliver the message again,
**without any reward**.

`claimForRedelivery()` requires the user deceased (`NotDeliverable`, the same finality rule as `claim()`), a valid index
(`InvalidIndex`), the message not revoked (`MessageWasRevoked`), and a proven delivery for the message's mode
(`DeliveryNotProven` otherwise):

| Mode          | Proven when                                                                                                                              |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `Passive`     | every recipient hash is proven via `proveDelivery()` (`provenRecipientsBitmap` full; a message without recipient hashes is never proven) |
| `SemiPassive` | `proveSignedReceipt()` succeeded                                                                                                         |
| `Active`      | `resolveAcknowledgement()` verified a match                                                                                              |

This is the same predicate that makes `resetClaim()` revert with `DeliveryAlreadyProven` and that `claimReward()`
requires, and it cannot be undone. The call grants `msg.sender` `FHE.allow()` on the same handles as `claim()`: the key
share `s`, the recipient e-mail limbs and length, the passphrase hint limbs and length, and the sender's encrypted name
limbs and length (the ciphertext is public). It does not change `claimedBy`, `claimedAt`, the reward or the delivery
state: the reward stays with the claimer of record, paid or payable through `claimReward()`. It does not grant the
SemiPassive salt `psi`. Emits `RedeliveryGranted(user, index, deliverer)` on the first call by an address; a repeated
call by the same address is a no-op (idempotent per caller). Any number of addresses may call it.

`retrieveForRedelivery()` returns the same tuple as `retrieve()` to an address that called `claimForRedelivery()` for
that message (`NotClaimant` otherwise); `retrieve()` itself still serves only the sender and the claimer of record.
`getRedeliveryStatus()` returns whether the message is open for re-delivery (user deceased, message not revoked,
delivery proven) and whether `account` already obtained access.

## A message without a proven delivery needs no such path: after `DELIVERY_DEADLINE` anyone may `resetClaim()` it and claim it again. All three functions live in `FarewellExtension` and are reached through the core's fallback.

## Council Management

### addCouncilMember()

```solidity
function addCouncilMember(address member) external
```

Add a council member (trusted person who can vote on liveness during grace period).

**Access**: Registered users only

**Parameters**: | Name | Type | Description | |------|------|-------------| | `member` | `address` | Address to add as
council member |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | Caller has not registered | |
`"invalid member"` | `member == address(0)` | | `"cannot add self"` | `member == msg.sender` | | `"already a member"` |
`member` already in council | | `"council full"` | Council size >= MAX_COUNCIL_SIZE (20) |

**Emits**:

- `CouncilMemberAdded(msg.sender, member)`

**Notes**:

- Each user has a separate council (up to 20 members).
- No stake or permission check — council members are trusted by the user.
- Council members can only vote during grace period.
- Grants FHE decryption access via `FHE.allow()` to the member for the user's encrypted name limbs.

---

### removeCouncilMember()

```solidity
function removeCouncilMember(address member) external
```

Remove a council member.

**Access**: User only (caller is the user whose council it is)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `member` | `address` | Address to remove |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"not a member"` | `member` not in caller's council | |
`"member not found"` | Member not found in array (should not happen) |

**Emits**:

- `CouncilMemberRemoved(msg.sender, member)`

**Notes**:

- Clears any active vote by the member.
- Removes from reverse index (`memberToUsers`).
- Swaps with last element for efficient removal.

---

### voteOnStatus()

```solidity
function voteOnStatus(address user, bool voteAlive) external
```

Cast a vote on whether a user is alive or deceased during grace period.

**Access**: Council members only

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User to vote on | |
`voteAlive` | `bool` | `true` = vote alive, `false` = vote deceased |

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | User has not registered | |
`"not a council member"` | Caller is not in `user`'s council | | `"user already deceased"` | User is already marked
deceased | | `"status already finalized"` | An alive decision is still in force (restarted check-in period not yet
lapsed) | | `"not in grace period"` | Before check-in expires (`now <= lastCheckIn + checkInPeriod`) | |
`"grace period ended"` | After grace period expires (`now > lastCheckIn + checkInPeriod + gracePeriod`) | |
`"vote already decided"` | Majority already reached | | `"already voted"` | Caller already voted |

**Emits**:

- `GraceVoteCast(user, msg.sender, voteAlive)` — always emitted
- `StatusDecided(user, isAlive)` — if majority reached
- `Ping(user, block.timestamp)` — if voted alive and majority reached
- `Deceased(user, block.timestamp, msg.sender)` — if voted dead and majority reached

**Majority Logic**:

- Majority = `(councilSize / 2) + 1`
- If alive votes reach majority:
  - Set `user.finalAlive = true`
  - Reset `user.lastCheckIn = block.timestamp`
  - User returns to Alive status
- If dead votes reach majority:
  - Set `user.deceased = true`
  - User becomes immediately claimable

**Notes**:

- Voting is per-member (each member votes once).
- Once majority reached, voting closes (cannot change result).
- Council can override timeout for users believed to be alive due to unavoidable circumstances.

---

### getUsersForCouncilMember()

```solidity
function getUsersForCouncilMember(address member) external view returns (address[] memory userAddresses)
```

Get all users that a council member is serving on.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `member` | `address` | Council member
address |

**Returns**: | Name | Type | Description | |------|------|-------------| | `userAddresses` | `address[]` | Array of user
addresses |

**Reverts**: None

---

### getCouncilMembers()

```solidity
function getCouncilMembers(address user) external view returns (
    address[] memory members,
    uint64[] memory joinedAts
)
```

Get all council members and their join timestamps for a user.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address |

**Returns**: | Name | Type | Description | |------|------|-------------| | `members` | `address[]` | Array of council
member addresses | | `joinedAts` | `uint64[]` | Array of join timestamps |

**Reverts**: None

**Notes**:

- Arrays are parallel: `members[i]` joined at `joinedAts[i]`.

---

### getGraceVoteStatus()

```solidity
function getGraceVoteStatus(address user) external view returns (
    uint256 aliveVotes,
    uint256 deadVotes,
    bool decided,
    bool decisionAlive
)
```

Get the grace period vote status for a user.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address |

**Returns**: | Name | Type | Description | |------|------|-------------| | `aliveVotes` | `uint256` | Number of alive
votes cast | | `deadVotes` | `uint256` | Number of dead votes cast | | `decided` | `bool` | Whether a majority has been
reached | | `decisionAlive` | `bool` | The decision if decided (`true` = alive) |

**Reverts**: None

**Notes**:

- If `decided == false`, `decisionAlive` is meaningless.

---

### getGraceVote()

```solidity
function getGraceVote(address user, address member) external view returns (bool hasVoted, bool votedAlive)
```

Get how a specific council member voted on a user.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address | |
`member` | `address` | Council member address |

**Returns**: | Name | Type | Description | |------|------|-------------| | `hasVoted` | `bool` | Whether the member has
voted | | `votedAlive` | `bool` | How they voted (only valid if `hasVoted == true`) |

**Reverts**: None

**Notes**:

- If `hasVoted == false`, `votedAlive` is meaningless.

---

## Deposits & Rewards

### deposit()

```solidity
function deposit() external payable
```

Deposit ETH to fund delivery costs (used to cap rewards via `calculateReward()`).

**Access**: Registered users only, payable

**Parameters**: None (ETH sent via `msg.value`)

**Value Sent**: ETH amount (must be > 0)

**Returns**: None

**Reverts**: | Error | Reason | |-------|--------| | `"not registered"` | Caller has not registered | |
`"must deposit something"` | `msg.value == 0` |

**Emits**:

- `DepositAdded(msg.sender, msg.value)`

**Notes**:

- Deposit accumulates (multiple calls add to the balance).
- Used as a cap for reward calculation.
- Not required for basic message operations, only for reward-based delivery.

---

### getDeposit()

```solidity
function getDeposit(address user) external view returns (uint256)
```

Get a user's ETH deposit balance.

**Access**: Public (view)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `user` | `address` | User address |

**Returns**: | Name | Type | Description | |------|------|-------------| | ``|`uint256` | Deposit balance in Wei |

**Reverts**: None

**Notes**:

- Returns 0 if user has no deposit or is not registered.

---

## Admin Functions

### setZkEmailVerifier()

```solidity
function setZkEmailVerifier(address _verifier) external
```

Set the Groth16 verifier contract address (owner only). Required for `proveDelivery()` to work.

**Access**: Owner only

**Parameters**: | Name | Type | Description | |------|------|-------------| | `_verifier` | `address` | Address of
Groth16 verifier contract |

**Returns**: None

**Reverts**: None (reverts if not owner, from `onlyOwner` modifier)

**Emits**:

- `ZkEmailVerifierSet(_verifier)`

**Notes**:

- Verifier must implement `IGroth16Verifier.verifyProof()`.
- If not set, `proveDelivery()` will revert with `"verifier not configured"`.

---

### setTrustedDkimKey()

```solidity
function setTrustedDkimKey(bytes32 domain, uint256 pubkeyHash, bool trusted) external
```

Set a DKIM public key hash as trusted or untrusted (owner only).

**Access**: Owner only

**Parameters**: | Name | Type | Description | |------|------|-------------| | `domain` | `bytes32` | Domain hash (use
`bytes32(0)` for global trust, or domain-specific hash) | | `pubkeyHash` | `uint256` | DKIM public key hash (RSA-2048) |
| `trusted` | `bool` | Whether to trust this key |

**Returns**: None

**Reverts**: None

**Emits**:

- `DkimKeyUpdated(domain, pubkeyHash, trusted)`

**Notes**:

- Currently uses `bytes32(0)` as global domain.
- Future versions may support domain-specific keys.
- DKIM public key hashes are checked during `proveDelivery()`.

---

## Discoverability

### setDiscoverable()

```solidity
function setDiscoverable(bool _discoverable) external
```

Toggle whether the calling user appears in the on-chain discoverable users list. Users are **not** discoverable by
default — they must explicitly opt in.

**Access**: Registered users only

**Parameters**: | Name | Type | Description | |------|------|-------------| | `_discoverable` | `bool` | `true` to opt
in, `false` to opt out |

**Returns**: None

**Reverts**:

- `NotRegistered()` — Caller is not registered
- `AlreadyDiscoverable()` — Caller is already in the list (when opting in)
- `NotDiscoverable()` — Caller is not in the list (when opting out)

**Emits**:

- `DiscoverabilityChanged(msg.sender, _discoverable)`

**Notes**:

- Opt-out uses swap-and-pop removal for gas efficiency.
- Opting in makes the user's address publicly enumerable — this reveals them as a Farewell user.

---

### getDiscoverableUsers()

```solidity
function getDiscoverableUsers(uint256 offset, uint256 limit) external view returns (address[] memory)
```

Returns a paginated slice of the discoverable users list.

**Access**: Anyone (view function)

**Parameters**: | Name | Type | Description | |------|------|-------------| | `offset` | `uint256` | Starting index | |
`limit` | `uint256` | Maximum number of addresses to return |

**Returns**: `address[]` — Array of discoverable user addresses (up to `limit` entries)

**Reverts**: Never (returns empty array if offset is out of range)

**Notes**:

- Use with `getDiscoverableCount()` to implement pagination.
- Array order may change when users opt out (swap-and-pop).

---

### getDiscoverableCount()

```solidity
function getDiscoverableCount() external view returns (uint256)
```

Returns the total number of discoverable users.

**Access**: Anyone (view function)

**Returns**: `uint256` — Total count of users who opted into discoverability

---

## Events

All events listed with their parameters and descriptions.

### UserRegistered

```solidity
event UserRegistered(address indexed user, uint64 checkInPeriod, uint64 gracePeriod, uint64 registeredOn)
```

Emitted when a new user registers.

| Indexed | Name            | Type      | Description                |
| ------- | --------------- | --------- | -------------------------- |
| Yes     | `user`          | `address` | New user's address         |
| No      | `checkInPeriod` | `uint64`  | Check-in period in seconds |
| No      | `gracePeriod`   | `uint64`  | Grace period in seconds    |
| No      | `registeredOn`  | `uint64`  | Registration timestamp     |

---

### UserUpdated

```solidity
event UserUpdated(address indexed user, uint64 checkInPeriod, uint64 gracePeriod, uint64 registeredOn)
```

Emitted when an existing user updates their settings (name, periods).

| Indexed | Name            | Type      | Description                                 |
| ------- | --------------- | --------- | ------------------------------------------- |
| Yes     | `user`          | `address` | User's address                              |
| No      | `checkInPeriod` | `uint64`  | New check-in period                         |
| No      | `gracePeriod`   | `uint64`  | New grace period                            |
| No      | `registeredOn`  | `uint64`  | Original registration timestamp (unchanged) |

---

### Ping

```solidity
event Ping(address indexed user, uint64 when)
```

Emitted when a user checks in via `ping()`, `register()`, or after council votes alive.

| Indexed | Name   | Type      | Description        |
| ------- | ------ | --------- | ------------------ |
| Yes     | `user` | `address` | User's address     |
| No      | `when` | `uint64`  | Check-in timestamp |

---

### Deceased

```solidity
event Deceased(address indexed user, uint64 when, address indexed notifier)
```

Emitted when a user is marked deceased via `markDeceased()` or council vote.

| Indexed | Name       | Type      | Description                                                                            |
| ------- | ---------- | --------- | -------------------------------------------------------------------------------------- |
| Yes     | `user`     | `address` | User's address                                                                         |
| No      | `when`     | `uint64`  | Timestamp of marking                                                                   |
| Yes     | `notifier` | `address` | Address that marked the user deceased (`address(0)` for council-triggered transitions) |

---

### MessageAdded

```solidity
event MessageAdded(address indexed user, uint256 indexed index)
```

Emitted when a message is added via `addMessage()` or `addMessageWithReward()`.

| Indexed | Name    | Type      | Description                               |
| ------- | ------- | --------- | ----------------------------------------- |
| Yes     | `user`  | `address` | Message owner                             |
| Yes     | `index` | `uint256` | Message index in `users[user].messages[]` |

---

### MessageEdited

```solidity
event MessageEdited(address indexed user, uint256 indexed index)
```

Emitted when a message is edited via `editMessage()`.

| Indexed | Name    | Type      | Description   |
| ------- | ------- | --------- | ------------- |
| Yes     | `user`  | `address` | Message owner |
| Yes     | `index` | `uint256` | Message index |

---

### MessageRevoked

```solidity
event MessageRevoked(address indexed user, uint256 indexed index)
```

Emitted when a message is revoked via `revokeMessage()`.

| Indexed | Name    | Type      | Description   |
| ------- | ------- | --------- | ------------- |
| Yes     | `user`  | `address` | Message owner |
| Yes     | `index` | `uint256` | Message index |

---

### Claimed

```solidity
event Claimed(address indexed user, uint256 indexed index, address indexed claimer)
```

Emitted when a message is claimed via `claim()`.

| Indexed | Name      | Type      | Description                  |
| ------- | --------- | --------- | ---------------------------- |
| Yes     | `user`    | `address` | Deceased user's address      |
| Yes     | `index`   | `uint256` | Message index                |
| Yes     | `claimer` | `address` | Address claiming the message |

---

### ClaimReset

```solidity
event ClaimReset(address indexed user, uint256 indexed index, address indexed previousClaimer)
```

Emitted when a claimed message is reset via `resetClaim()` after the delivery deadline expires.

| Indexed | Name              | Type      | Description                          |
| ------- | ----------------- | --------- | ------------------------------------ |
| Yes     | `user`            | `address` | Deceased user's address              |
| Yes     | `index`           | `uint256` | Message index                        |
| Yes     | `previousClaimer` | `address` | Address of the claimer being removed |

---

### RedeliveryGranted

```solidity
event RedeliveryGranted(address indexed user, uint256 indexed index, address indexed deliverer)
```

Emitted when an address obtains the released data of a delivered message through `claimForRedelivery()` (no reward).

| Indexed | Name        | Type      | Description                                 |
| ------- | ----------- | --------- | ------------------------------------------- |
| Yes     | `user`      | `address` | Deceased user's address                     |
| Yes     | `index`     | `uint256` | Message index                               |
| Yes     | `deliverer` | `address` | Address granted access to the released data |

---

### CouncilMemberAdded

```solidity
event CouncilMemberAdded(address indexed user, address indexed member)
```

Emitted when a council member is added via `addCouncilMember()`.

| Indexed | Name     | Type      | Description                |
| ------- | -------- | --------- | -------------------------- |
| Yes     | `user`   | `address` | User adding the member     |
| Yes     | `member` | `address` | New council member address |

---

### CouncilMemberRemoved

```solidity
event CouncilMemberRemoved(address indexed user, address indexed member)
```

Emitted when a council member is removed via `removeCouncilMember()`.

| Indexed | Name     | Type      | Description                    |
| ------- | -------- | --------- | ------------------------------ |
| Yes     | `user`   | `address` | User removing the member       |
| Yes     | `member` | `address` | Removed council member address |

---

### GraceVoteCast

```solidity
event GraceVoteCast(address indexed user, address indexed voter, bool votedAlive)
```

Emitted when a council member votes during grace period via `voteOnStatus()`.

| Indexed | Name         | Type      | Description                     |
| ------- | ------------ | --------- | ------------------------------- |
| Yes     | `user`       | `address` | User being voted on             |
| Yes     | `voter`      | `address` | Council member voting           |
| No      | `votedAlive` | `bool`    | How they voted (`true` = alive) |

---

### StatusDecided

```solidity
event StatusDecided(address indexed user, bool isAlive)
```

Emitted when council voting reaches a majority decision.

| Indexed | Name      | Type      | Description                                          |
| ------- | --------- | --------- | ---------------------------------------------------- |
| Yes     | `user`    | `address` | User whose status was decided                        |
| No      | `isAlive` | `bool`    | Decision result (`true` = alive, `false` = deceased) |

---

### DepositAdded

```solidity
event DepositAdded(address indexed user, uint256 amount)
```

Emitted when a user deposits ETH via `deposit()`.

| Indexed | Name     | Type      | Description       |
| ------- | -------- | --------- | ----------------- |
| Yes     | `user`   | `address` | User depositing   |
| No      | `amount` | `uint256` | ETH amount in Wei |

---

### DeliveryProven

```solidity
event DeliveryProven(address indexed user, uint256 indexed messageIndex, uint256 recipientIndex, address claimer)
```

Emitted when a delivery proof is verified via `proveDelivery()`.

| Indexed | Name             | Type      | Description                  |
| ------- | ---------------- | --------- | ---------------------------- |
| Yes     | `user`           | `address` | Deceased user                |
| Yes     | `messageIndex`   | `uint256` | Message index                |
| No      | `recipientIndex` | `uint256` | Recipient index proven       |
| No      | `claimer`        | `address` | Claimer submitting the proof |

---

### RewardClaimed

```solidity
event RewardClaimed(address indexed user, uint256 indexed messageIndex, address indexed claimer, uint256 amount)
```

Emitted when a claimer claims a reward via `claimReward()`.

| Indexed | Name           | Type      | Description              |
| ------- | -------------- | --------- | ------------------------ |
| Yes     | `user`         | `address` | Deceased user            |
| Yes     | `messageIndex` | `uint256` | Message index            |
| Yes     | `claimer`      | `address` | Claimer receiving reward |
| No      | `amount`       | `uint256` | ETH amount in Wei        |

---

### ConfidentialRewardClaimed

```solidity
event ConfidentialRewardClaimed(address indexed user, uint256 indexed messageIndex, address indexed claimer, address token, bool shielded)
```

Emitted when a confidential reward is paid: `shielded = true` for `claimReward()` (cToken transfer), `false` for
`claimRewardUnshielded()` (unwrap to the underlying ERC-20). The amount is not in the event.

---

### ZkEmailVerifierSet

```solidity
event ZkEmailVerifierSet(address verifier)
```

Emitted when the zk-email Groth16 verifier is set via `setZkEmailVerifier()`.

| Indexed | Name       | Type      | Description               |
| ------- | ---------- | --------- | ------------------------- |
| No      | `verifier` | `address` | Verifier contract address |

---

### DkimKeyUpdated

```solidity
event DkimKeyUpdated(bytes32 domain, uint256 pubkeyHash, bool trusted)
```

Emitted when a DKIM key trust status is updated via `setTrustedDkimKey()`.

| Indexed | Name         | Type      | Description          |
| ------- | ------------ | --------- | -------------------- |
| No      | `domain`     | `bytes32` | Domain hash          |
| No      | `pubkeyHash` | `uint256` | DKIM public key hash |
| No      | `trusted`    | `bool`    | New trust status     |

---

### DiscoverabilityChanged

```solidity
event DiscoverabilityChanged(address indexed user, bool discoverable)
```

Emitted when a user changes their discoverability setting via `setDiscoverable()`.

| Indexed | Name           | Type      | Description                              |
| ------- | -------------- | --------- | ---------------------------------------- |
| Yes     | `user`         | `address` | The user who changed discoverability     |
| No      | `discoverable` | `bool`    | `true` if opted in, `false` if opted out |

---

### EncryptedVotingChanged

```solidity
event EncryptedVotingChanged(address indexed user, bool indexed enabled)
```

Emitted when a user toggles their encrypted voting mode via `setEncryptedVoting()`.

| Indexed | Name      | Type      | Description                                              |
| ------- | --------- | --------- | -------------------------------------------------------- |
| Yes     | `user`    | `address` | The user who changed their voting mode                   |
| Yes     | `enabled` | `bool`    | `true` if encrypted voting enabled, `false` if plaintext |

---

## Error Reference

Complete table of all error strings and their causes.

| Error String                         | Function(s)                                      | When Thrown                                   |
| ------------------------------------ | ------------------------------------------------ | --------------------------------------------- |
| `"checkInPeriod too short"`          | `register()` overloads                           | `checkInPeriod < 1 days`                      |
| `"gracePeriod too short"`            | `register()` overloads                           | `gracePeriod < 1 days`                        |
| `"name too long"`                    | `register()`, `setEncryptedName()`               | `nameByteLen > 128`                           |
| `"user is deceased"`                 | `register()`, `editMessage()`, `revokeMessage()` | User marked deceased                          |
| `"check-in period expired"`          | `register()` (existing user)                     | Attempting update after check-in window       |
| `"not registered"`                   | Multiple                                         | User has not registered (`lastCheckIn == 0`)  |
| `"user marked deceased"`             | `ping()`                                         | User is deceased                              |
| `"user already deceased"`            | `markDeceased()`, `voteOnStatus()`               | User already deceased                         |
| `"not timed out"`                    | `markDeceased()`                                 | Timeout deadline not reached                  |
| `"email len=0"`                      | `addMessage()`, `editMessage()`                  | `emailByteLen == 0`                           |
| `"email too long"`                   | `addMessage()`, `editMessage()`                  | `emailByteLen > 224`                          |
| `"no limbs"`                         | `addMessage()`, `editMessage()`                  | `limbs.length == 0`                           |
| `"bad payload size"`                 | `addMessage()`, `editMessage()`                  | `payload.length == 0`                         |
| `"payload too long"`                 | `addMessage()`, `editMessage()`                  | `payload.length > 10240`                      |
| `"limbs must match padded length"`   | `addMessage()`, `editMessage()`                  | `limbs.length != 7`                           |
| `"must include reward"`              | `addMessageWithReward()`                         | `msg.value == 0`                              |
| `"must have at least one recipient"` | `addMessageWithReward()`                         | `recipientEmailHashes.length == 0`            |
| `"too many recipients"`              | `addMessageWithReward()`                         | `recipientEmailHashes.length > 256`           |
| `"invalid index"`                    | Multiple                                         | Message index out of bounds                   |
| `"already revoked"`                  | `revokeMessage()`                                | Message already revoked                       |
| `"cannot revoke claimed message"`    | `revokeMessage()`                                | Message already claimed                       |
| `"cannot edit revoked message"`      | `editMessage()`                                  | Message already revoked                       |
| `"cannot edit claimed message"`      | `editMessage()`                                  | Message already claimed                       |
| `"not deliverable"`                  | `claim()`                                        | User not deceased                             |
| `"still exclusive for the notifier"` | `claim()`                                        | Within 24h of marking and caller not notifier |
| `"message was revoked"`              | `claim()`, `retrieve()`                          | Message revoked                               |
| `"already claimed"`                  | `claim()`                                        | Message already claimed                       |
| `"delivery deadline not expired"`    | `resetClaim()`                                   | Delivery deadline has not yet expired         |
| `"owner not deceased"`               | `retrieve()`                                     | Non-owner retrieving for alive user           |
| `"message not claimed"`              | `retrieve()`, `proveDelivery()`, `claimReward()` | Message not claimed                           |
| `"not claimant"`                     | `retrieve()`                                     | Non-owner not the claimer                     |
| `"not the claimer"`                  | `proveDelivery()`, `claimReward()`               | Caller not the claimer                        |
| `"user not deceased"`                | `proveDelivery()`, `claimReward()`               | User not deceased                             |
| `"invalid recipient"`                | `proveDelivery()`, `getRecipientEmailHash()`     | Recipient index out of bounds                 |
| `"already proven"`                   | `proveDelivery()`                                | Recipient already proven (bitmap bit set)     |
| `"invalid proof"`                    | `proveDelivery()`                                | ZK proof verification failed                  |
| `"verifier not configured"`          | `_verifyZkEmailProof()` (internal)               | `zkEmailVerifier == address(0)`               |
| `"no reward"`                        | `claimReward()`                                  | Message has no reward                         |
| `"not all recipients proven"`        | `claimReward()`                                  | Bitmap incomplete                             |
| `"already claimed"` (reward)         | `claimReward()`                                  | Reward already claimed (double-claim)         |
| `"ETH transfer failed"`              | `revokeMessage()`, `claimReward()`               | ETH transfer reverted                         |
| `"must deposit something"`           | `deposit()`                                      | `msg.value == 0`                              |
| `"invalid member"`                   | `addCouncilMember()`                             | `member == address(0)`                        |
| `"cannot add self"`                  | `addCouncilMember()`                             | `member == msg.sender`                        |
| `"already a member"`                 | `addCouncilMember()`                             | Member already in council                     |
| `"council full"`                     | `addCouncilMember()`                             | `councils[user].length >= 20`                 |
| `"not a member"`                     | `removeCouncilMember()`                          | Member not in council                         |
| `"member not found"`                 | `removeCouncilMember()`                          | Member not found in array                     |
| `"not a council member"`             | `voteOnStatus()`                                 | Caller not in user's council                  |
| `"status already finalized"`         | `voteOnStatus()`                                 | Alive decision still in force                 |
| `"not in grace period"`              | `voteOnStatus()`                                 | Before grace period starts                    |
| `"grace period ended"`               | `voteOnStatus()`                                 | After grace period expires                    |
| `"vote already decided"`             | `voteOnStatus()`                                 | Majority already reached                      |
| `"already voted"`                    | `voteOnStatus()`                                 | Member already voted                          |
| `"already discoverable"`             | `setDiscoverable(true)`                          | User already in discoverable list             |
| `"not discoverable"`                 | `setDiscoverable(false)`                         | User not in discoverable list                 |

---

## Related Documentation

- **[Protocol Specification](protocol.md)** — High-level protocol design and user flow
- **[Delivery Proof Architecture](proof-structure.md)** — ZK-email proof format, circuit details, and verification
- **[Building a Client](building-a-client.md)** — Step-by-step guide with TypeScript examples
- **[README](../README.md)** — Project overview, key sharing scheme, and features
- **[Zama FHEVM Docs](https://docs.zama.ai/fhevm)** — FHE runtime documentation
- **[zk.email](https://docs.zk.email/)** — ZK email proof specification

---

## Version History

| Version | Date       | Notes                                               |
| ------- | ---------- | --------------------------------------------------- |
| 1.0     | 2025-02-24 | Initial contract deployment on Sepolia              |
| 2.0     | Pending    | FHEVM v0.9 upgrade (initiated via `initializeV2()`) |

---

## License

BSD 3-Clause Clear License
