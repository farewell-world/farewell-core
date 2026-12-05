// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity 0.8.27;

import {euint256, euint128, euint64, euint32, euint8, ebool} from "@fhevm/solidity/lib/FHE.sol";

// OZ non-upgradeable imports
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

// ERC-20 support
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @title Groth16 verifier interface for zk-email proofs
/// @author Farewell Protocol
/// @notice Interface for Groth16 zk-SNARK proof verification used in zk-email delivery proofs
interface IGroth16Verifier {
    /// @notice Verify a Groth16 proof
    /// @param pA First proof element (G1 point)
    /// @param pB Second proof element (G2 point)
    /// @param pC Third proof element (G1 point)
    /// @param pubSignals Public signals for the proof
    /// @return True if the proof is valid, false otherwise
    function verifyProof(
        uint256[2] calldata pA,
        uint256[2][2] calldata pB,
        uint256[2] calldata pC,
        uint256[] calldata pubSignals
    ) external view returns (bool);
}

/// @title Subset of ERC-7984 (OpenZeppelin confidential-contracts) used for confidential rewards
/// @notice Zama's cUSDT/cUSDC are ERC7984ERC20Wrapper tokens. A transfer whose amount exceeds the balance
///         moves zero without reverting and returns the actually transferred amount. The caller must hold
///         ACL access to the amount handle, and the token needs (transient) access to compute on it.
interface IConfidentialToken {
    /// @notice Transfer an encrypted amount to `to`; returns the amount actually transferred
    function confidentialTransfer(address to, euint64 amount) external returns (euint64 transferred);
    /// @notice Transfer an encrypted amount from `from` to `to` (caller must be an operator of `from`)
    function confidentialTransferFrom(address from, address to, euint64 amount) external returns (euint64 transferred);
    /// @notice Burn `amount` from `from` and request its unwrap to the underlying ERC-20
    /// @dev ERC7984ERC20Wrapper only: burns `amount` from `from`; `to` receives the underlying on finalizeUnwrap
    function unwrap(address from, address to, euint64 amount) external returns (bytes32 unwrapRequestId);
}

// solhint-disable max-states-count
/// @title FarewellStorage - Abstract base contract with all shared state for the Farewell protocol
/// @author Farewell Protocol
/// @notice Contains all structs, enums, errors, events, storage variables, constants, and modifiers
///         shared between Farewell and FarewellExtension. Both contracts inherit from this to
///         guarantee identical storage layouts, which is required for the delegatecall pattern.
/// @dev Lint: max-states-count disabled; single storage base shared by core and extension (delegatecall layout).
abstract contract FarewellStorage is Ownable, ReentrancyGuard {
    // solhint-enable max-states-count
    using SafeERC20 for IERC20;

    // Notifier is the entity that marked a user as deceased
    struct Notifier {
        uint64 notificationTime; // seconds
        address notifierAddress;
    }

    /// @dev Encrypted string as 32-byte limbs (each limb is an euint256) + encrypted original length.
    ///      All values are padded to their maximum byte length before encryption to prevent length leakage.
    struct EncryptedString {
        euint256[] limbs;
        euint32 byteLen; // encrypted original byte length — revealed only to authorized parties via re-encryption
    }

    /// @notice Reward type for messages
    enum RewardType {
        None,
        Eth,
        Erc20,
        ConfidentialErc20
    }

    struct Message {
        // Encrypted recipient email (coprocessor-backed euints) + encrypted skShare.
        EncryptedString recipientEmail; // encrypted recipient e-mail
        euint128 _skShare;
        // Multi-token reward fields
        RewardType rewardType;
        address rewardToken; // address(0) for ETH
        uint256 reward; // plaintext amount (ETH or ERC-20), 0 for confidential
        euint64 encryptedRewardAmount; // amount actually pulled from the sender (ConfidentialErc20 only)
        // ZK-Email proof fields
        uint256 provenRecipientsBitmap; // Bitmap tracking which recipients have been proven (up to 256)
        bytes32[] recipientEmailHashes; // Poseidon hashes of each recipient email (for multi-recipient)
        // Poseidon commitment to the delivery package (messageId, s, keccak256(C), enc, kdf)
        bytes32 deliveryCommitment;
        bytes32 hash; // Hash of all input attributes
        // Your payload (already encrypted off-chain, e.g., tar+gpg) is fine to be public bytes
        bytes payload; // encrypted message
        uint64 createdAt;
        address claimedBy;
        bool claimed;
        uint64 claimedAt; // timestamp when claimed — used for delivery deadline
        bool revoked; // Marks if message has been revoked by owner (cannot be claimed)
        /// @notice Public message stored in cleartext - visible to anyone
        string publicMessage;
        // === Fields added for passphrase-based key derivation ===
        string cryptoScheme; // e.g., "AES-128-GCM;SHAKE128"
        EncryptedString passphraseHint; // FHE-encrypted optional hint (max 64 bytes, 2 limbs)
    }

    struct CouncilMember {
        address member; // Council member address
        uint64 joinedAt; // Timestamp when member joined
    }

    /// @notice User status enum for getUserState
    enum UserStatus {
        Alive, // User is active and within check-in period
        Grace, // User missed check-in but is within grace period
        Deceased, // User is deceased (finalized or timeout)
        // Council voted the user alive: the timer was restarted and the decision expires
        // with the new check-in period
        FinalAlive
    }

    /// @notice Council vote during grace period to decide alive/dead status
    struct GraceVote {
        mapping(address => bool) hasVoted; // Track who has voted
        mapping(address => bool) votedAlive; // Track how each member voted (true=alive, false=dead)
        uint256 aliveVotes; // Count of alive votes
        uint256 deadVotes; // Count of dead votes
        bool decided; // Whether a decision has been reached
        bool decisionAlive; // The decision (true=alive, false=dead)
    }

    // solhint-disable gas-struct-packing
    /// @notice Encrypted council vote state using FHEVM
    /// @dev Lint: gas-struct-packing disabled; deployed storage layout, cannot be reordered.
    struct EncryptedGraceVote {
        // solhint-enable gas-struct-packing
        mapping(address => bool) hasAttempted; // who has called the function (plaintext, for trigger)
        mapping(address => euint8) voterAliveContrib; // per-voter alive contribution (0 or 1, encrypted)
        mapping(address => euint8) voterDeadContrib; // per-voter dead contribution (0 or 1, encrypted)
        euint8 encAliveSum; // running sum of alive votes (encrypted)
        euint8 encDeadSum; // running sum of dead votes (encrypted)
        uint256 uniqueAttempts; // plaintext count of unique voters (for trigger)
        bool decryptionRequested; // whether decryption was triggered
        euint8 encResult; // packed result handle (0/1/2)
        uint8 decryptedResult; // cleartext after KMS verification
        bool resultVerified; // KMS proof verified
        bool decided; // decision applied
        bool decisionAlive; // the applied decision
    }

    // Deployed storage layout, cannot be reordered.
    // solhint-disable-next-line gas-struct-packing
    struct User {
        EncryptedString encryptedName; // FHE-encrypted display name (4 limbs, max 128 bytes)
        uint64 checkInPeriod; // seconds
        uint64 gracePeriod; // seconds
        uint64 lastCheckIn; // timestamp
        uint64 registeredOn; // timestamp
        bool deceased; // set after timeout or council vote
        // set when the council voted the user alive; expires when the restarted check-in period lapses
        bool finalAlive;
        Notifier notifier; // who marked as deceased
        // All messages for this user live here
        Message[] messages;
        // Encrypted council voting
        bool encryptedVoting; // Whether council votes use FHE encryption (default true for new users)
    }

    /// @notice How delivery of a message must be proven for its reward to be paid (chosen by the sender)
    /// @dev Passive is the default (value 0), so messages that never set a mode keep the zk.email path.
    ///      Passive: proof of hand-off to the recipient's mail server (today: zk.email proveDelivery).
    ///      SemiPassive: EIP-712 receipt signed by a key the recipient registered with the sender
    ///        (commitment theta = keccak256(abi.encode(psi, recipient)), psi FHE-encrypted; proveSignedReceipt).
    ///      Active: FHE recipient acknowledgement (acknowledgeReceipt / resolveAcknowledgement).
    enum DeliveryMode {
        Passive,
        SemiPassive,
        Active
    }

    /// @notice Per-message delivery configuration and proof state (Active and SemiPassive modes)
    /// @dev Active: the sender stores a = SHAKE128("farewell-ack-v1" || sk)[0..16) encrypted. After the
    ///      message is claimed, the claimer of record submits an encrypted guess that the recipient prepared
    ///      for the claimer's address; only the boolean FHE.eq(ackSecret, guess) is ever publicly decrypted.
    ///      SemiPassive: the sender stores theta = keccak256(abi.encode(uint256(psi), recipient)) in clear and
    ///      psi encrypted; psi is released to the claimer of record, who submits (recipient, psi, signature).
    struct Delivery {
        DeliveryMode mode; // proof path that counts for the reward
        uint8 ackAttempts; // acknowledgement guesses in the current batch (MAX_ACK_ATTEMPTS per batch)
        bool ackPending; // a guess awaits resolveAcknowledgement
        bool acknowledged; // Active: a guess matched (the message was received and decrypted)
        bool receiptProven; // SemiPassive: a valid signed receipt was submitted
        uint64 ackPendingSince; // when the pending guess was submitted (for ACK_PENDING_TIMEOUT)
        uint64 ackCooldownEnd; // after a full batch, no new guess before this time (ACK_COOLDOWN)
        euint128 ackSecret; // Active: FHE-encrypted acknowledgement secret a (ACL: contract and sender)
        bytes32 ackMessageHash; // m.hash when the secret was set; a secret from before an edit is stale
        ebool ackPendingResult; // publicly decryptable FHE.eq(ackSecret, guess) of the pending attempt
        bytes32 recipientCommitment; // SemiPassive: theta = keccak256(abi.encode(uint256(psi), recipient))
        euint128 receiptSalt; // SemiPassive: FHE-encrypted psi (ACL: contract, sender, then the claimer of record)
    }

    /// @notice ZK-Email proof structure for Groth16 verification
    struct ZkEmailProof {
        uint256[2] pA;
        uint256[2][2] pB;
        uint256[2] pC;
        // [0]=recipientEmailHash, [1]=dkimPubkeyHash, [2]=deliveryCommitment, [3]=senderAddress
        uint256[] publicSignals;
    }

    // --- Custom Errors ---
    error NotRegistered();
    error UserDeceased();
    error UserAlive();
    error InvalidIndex();
    error AlreadyClaimed();
    error DeliveryDeadlineNotExpired();
    error DeliveryAlreadyProven();
    error MessageWasRevoked();
    error AlreadyRevoked();
    error NotDeliverable();
    error InvalidMember();
    error CannotAddSelf();
    error AlreadyCouncilMember();
    error CouncilFull();
    error NotCouncilMember();
    error MemberNotFound();
    error NotInGracePeriod();
    error GracePeriodEnded();
    error VoteAlreadyDecided();
    error AlreadyVoted();
    error EthTransferFailed();
    error CheckInPeriodTooShort();
    error GracePeriodTooShort();
    error NameTooLong();
    error CheckInExpired();
    error EmailLenZero();
    error EmailTooLong();
    error NoLimbs();
    error BadPayloadSize();
    error PayloadTooLong();
    error LimbsMismatch();
    error MustIncludeReward();
    error MustHaveRecipient();
    error TooManyRecipients();
    error NotClaimant();
    error AlreadyProven();
    error InvalidProof();
    error VerifierNotConfigured();
    error NoReward();
    error NotAllRecipientsProven();
    error AlreadyRewardClaimed();
    error StillExclusiveForNotifier();
    error NotTimedOut();
    error MessageNotClaimed();
    error AlreadyDiscoverable();
    error NotDiscoverable();
    error CouncilFrozenDuringGrace();
    error PublicMessageTooLong();
    error HintTooLong();
    error DecryptionNotRequested();
    error DecryptionAlreadyRequested();
    error ResultAlreadyVerified();
    error PlaintextVotingMode();
    error EncryptedVotingMode();
    error NoVotesCast();
    error TokenNotAllowed();
    error InvalidRewardType();
    error NotAlive();
    error DirectEthNotAccepted();
    error InvitationAlreadyPending();
    error NoSuchInvitation();
    error InvitationsNotAccepted();
    error ZeroAddress();
    error WrongDeliveryMode();
    error AckNotSet();
    error AlreadyAcknowledged();
    error AckDecryptionPending();
    error AckCooldown();
    error AckNotExpired();
    error ReceiptNotSet();
    error InvalidReceipt();
    error InvalidAddCall();
    error DeliveryNotProven();

    /// @notice Mapping of user address to user data
    mapping(address user => User config) public users;
    /// @notice Mapping of user address to their council members
    mapping(address user => CouncilMember[] members) public councils;
    /// @notice Quick lookup: user => member => isMember
    mapping(address user => mapping(address member => bool isMember)) public councilMembers;
    /// @notice Per-user grace period voting state
    mapping(address user => GraceVote vote) internal graceVotes;
    /// @notice Reverse index: member => users they're council for
    mapping(address member => address[] users) public memberToUsers;
    /// @notice Track if reward was already claimed (user+messageIndex hash)
    mapping(bytes32 rewardKey => bool claimed) public rewardsClaimed;

    /// @notice Mapping to track message hashes for efficient lookup
    mapping(bytes32 msgHash => bool exists) public messageHashes;

    /// @notice Groth16 verifier contract address for zk-email proofs
    address public zkEmailVerifier;
    /// @notice Trusted DKIM public key hashes per domain
    mapping(bytes32 domain => mapping(uint256 pubkeyHash => bool trusted)) public trustedDkimKeys;

    // Solidity automatically initializes all storage variables to zero by default.
    uint64 internal totalUsers;
    uint64 internal totalMessages;

    /// @notice Enumerable list of users who opted into discoverability
    address[] internal discoverableUsers;
    /// @notice 1-indexed position in discoverableUsers (0 = not in list)
    mapping(address user => uint256 position) internal discoverableIndex;

    /// @notice Per-user encrypted grace period voting state
    mapping(address user => EncryptedGraceVote vote) internal encryptedGraceVotes;

    /// @notice Whitelisted reward tokens (ERC-20 and confidential ERC-20)
    mapping(address token => bool allowed) public allowedRewardTokens;
    /// @notice Per-user per-token locked reward amounts (ETH and ERC-20)
    mapping(address user => mapping(address token => uint256)) public lockedTokenRewards;

    /// @notice Whether a user accepts council invitations (default: false)
    mapping(address user => bool accepting) public acceptingInvitations;

    /// @notice Pending invitations: inviter → invitee → true if pending
    mapping(address inviter => mapping(address invitee => bool pending)) internal pendingInvitations;

    /// @notice Reverse index: invitee → list of inviters with pending invitations
    mapping(address invitee => address[] inviters) internal pendingInviters;

    /// @notice Forward index: inviter → list of invitees with pending invitations
    mapping(address inviter => address[] invitees) internal pendingSentInvitees;

    /// @notice Per-message delivery mode and acknowledgement state: user => message index => state
    /// @dev Kept outside the Message struct so the existing storage layout is unchanged.
    mapping(address user => mapping(uint256 index => Delivery)) internal deliveries;

    /// @notice Open re-delivery: user => message index => address => granted access through claimForRedelivery
    /// @dev Records who obtained the released data after a proven delivery (no reward, claimedBy unchanged).
    mapping(address user => mapping(uint256 index => mapping(address account => bool granted))) internal redeliverers;

    // -----------------------
    // Events
    // -----------------------

    /// @notice Emitted when a user's registration settings are updated
    /// @param user The user's address
    /// @param checkInPeriod The new check-in period in seconds
    /// @param gracePeriod The new grace period in seconds
    /// @param registeredOn The original registration timestamp
    event UserUpdated(
        address indexed user,
        uint64 indexed checkInPeriod,
        uint64 indexed gracePeriod,
        uint64 registeredOn
    );

    /// @notice Emitted when a new user registers
    /// @param user The user's address
    /// @param checkInPeriod The check-in period in seconds
    /// @param gracePeriod The grace period in seconds
    /// @param registeredOn The registration timestamp
    event UserRegistered(
        address indexed user,
        uint64 indexed checkInPeriod,
        uint64 indexed gracePeriod,
        uint64 registeredOn
    );

    /// @notice Emitted when a user performs a check-in
    /// @param user The user's address
    /// @param when The timestamp of the check-in
    event Ping(address indexed user, uint64 indexed when);

    /// @notice Emitted when a user is marked as deceased
    /// @param user The user's address
    /// @param when The timestamp of the deceased marking
    /// @param notifier The address that triggered the deceased marking
    event Deceased(address indexed user, uint64 indexed when, address indexed notifier);

    /// @notice Emitted when a message is added
    /// @param user The owner's address
    /// @param index The index of the new message
    event MessageAdded(address indexed user, uint256 indexed index);

    /// @notice Emitted when a message is claimed
    /// @param user The owner's address
    /// @param index The message index
    /// @param claimer The address that claimed the message
    event Claimed(address indexed user, uint256 indexed index, address indexed claimer);

    /// @notice Emitted when a claim is reset after the delivery deadline expires
    /// @param user The deceased user's address
    /// @param index The message index
    /// @param previousClaimer The address whose claim was reset
    event ClaimReset(address indexed user, uint256 indexed index, address indexed previousClaimer);

    /// @notice Emitted when a message is edited
    /// @param user The owner's address
    /// @param index The message index
    event MessageEdited(address indexed user, uint256 indexed index);

    /// @notice Emitted when a message is revoked
    /// @param user The owner's address
    /// @param index The message index
    event MessageRevoked(address indexed user, uint256 indexed index);

    /// @notice Emitted when a council member is added
    /// @param user The user's address
    /// @param member The council member's address
    event CouncilMemberAdded(address indexed user, address indexed member);

    /// @notice Emitted when a council member is removed
    /// @param user The user's address
    /// @param member The removed council member's address
    event CouncilMemberRemoved(address indexed user, address indexed member);

    /// @notice Emitted when a council member casts a grace period vote
    /// @param user The user being voted on
    /// @param voter The council member casting the vote
    /// @param votedAlive True if the voter voted alive, false if voted dead
    event GraceVoteCast(address indexed user, address indexed voter, bool indexed votedAlive);

    /// @notice Emitted when the council reaches a majority decision
    /// @param user The user whose status was decided
    /// @param isAlive True if the council voted alive, false if deceased
    event StatusDecided(address indexed user, bool indexed isAlive);

    /// @notice Emitted when a delivery reward is claimed after proof submission
    /// @param user The deceased user's address
    /// @param messageIndex The message index
    /// @param claimer The address claiming the reward
    /// @param amount The reward amount in wei
    event RewardClaimed(address indexed user, uint256 indexed messageIndex, address indexed claimer, uint256 amount);

    /// @notice Emitted when a zk-email delivery proof is verified for a recipient
    /// @param user The deceased user's address
    /// @param messageIndex The message index
    /// @param recipientIndex The recipient index within the message
    /// @param claimer The address that submitted the proof
    event DeliveryProven(
        address indexed user,
        uint256 indexed messageIndex,
        uint256 recipientIndex,
        address indexed claimer
    );

    /// @notice Emitted when the zk-email verifier contract address is updated
    /// @param verifier The new verifier contract address
    event ZkEmailVerifierSet(address indexed verifier);

    /// @notice Emitted when a DKIM key trust status is updated
    /// @param domain The domain hash
    /// @param pubkeyHash The DKIM public key hash
    /// @param trusted Whether the key is now trusted
    event DkimKeyUpdated(bytes32 domain, uint256 indexed pubkeyHash, bool indexed trusted);

    /// @notice Emitted when a user changes their discoverability setting
    /// @param user The user's address
    /// @param discoverable Whether the user is now discoverable
    event DiscoverabilityChanged(address indexed user, bool indexed discoverable);

    /// @notice Emitted when an encrypted council vote is cast (vote value is NOT revealed)
    /// @param user The user being voted on
    /// @param voter The council member casting the encrypted vote
    event EncryptedGraceVoteCast(address indexed user, address indexed voter);

    /// @notice Emitted when decryption of an encrypted vote result is requested
    /// @param user The user whose vote result is being decrypted
    event VoteDecryptionRequested(address indexed user);

    /// @notice Emitted when an encrypted vote result is verified and applied
    /// @param user The user whose status was decided
    /// @param result The decrypted result (0=no majority, 1=alive, 2=deceased)
    /// @dev Lint: gas-indexed-events disabled; indexing would change the deployed event signature.
    event EncryptedVoteResolved(address indexed user, uint8 result); // solhint-disable-line gas-indexed-events

    /// @notice Emitted when a reward token is whitelisted or removed
    /// @param token The token address
    /// @param allowed Whether the token is now allowed
    event RewardTokenWhitelisted(address indexed token, bool indexed allowed);

    /// @notice Emitted when a token (ERC-20) reward is claimed
    /// @param user The deceased user's address
    /// @param messageIndex The message index
    /// @param claimer The address claiming the reward
    /// @param token The token address
    /// @param amount The reward amount
    event TokenRewardClaimed(
        address indexed user,
        uint256 indexed messageIndex,
        address indexed claimer,
        address token,
        uint256 amount
    );

    /// @notice Emitted when a confidential token reward is claimed
    /// @param user The deceased user's address
    /// @param messageIndex The message index
    /// @param claimer The address claiming the reward
    /// @param token The confidential token address
    /// @param shielded True for a confidential transfer, false for an unwrap to the underlying ERC-20
    event ConfidentialRewardClaimed(
        address indexed user,
        uint256 indexed messageIndex,
        address indexed claimer,
        address token,
        bool shielded
    );

    /// @notice Emitted when a user toggles encrypted voting mode
    /// @param user The user's address
    /// @param enabled Whether encrypted voting is now enabled
    event EncryptedVotingChanged(address indexed user, bool indexed enabled);

    /// @notice Emitted when a council invitation is sent
    /// @param user The inviter's address
    /// @param member The invited address
    event CouncilInvitationSent(address indexed user, address indexed member);

    /// @notice Emitted when a council invitation is cancelled by the inviter
    /// @param user The inviter's address
    /// @param member The invitee's address
    event CouncilInvitationCancelled(address indexed user, address indexed member);

    /// @notice Emitted when a council invitation is accepted by the invitee
    /// @param user The inviter's address
    /// @param member The invitee's address
    event CouncilInvitationAccepted(address indexed user, address indexed member);

    /// @notice Emitted when a council invitation is declined by the invitee
    /// @param user The inviter's address
    /// @param member The invitee's address
    event CouncilInvitationDeclined(address indexed user, address indexed member);

    /// @notice Emitted when a user changes their acceptingInvitations setting
    /// @param user The user's address
    /// @param accepting Whether the user now accepts invitations
    event AcceptingInvitationsChanged(address indexed user, bool indexed accepting);

    /// @notice Emitted when the sender sets the delivery mode of a message
    ///         (and, for Active, its acknowledgement secret)
    /// @param user The sender's address
    /// @param index The message index
    /// @param mode The delivery mode
    event DeliveryModeSet(address indexed user, uint256 indexed index, DeliveryMode mode);

    /// @notice Emitted when an encrypted acknowledgement guess is submitted (its value is NOT revealed)
    /// @param user The deceased sender's address
    /// @param index The message index
    /// @param submitter The address that submitted the guess
    /// @param attempt The attempt number (1-based)
    event AcknowledgementSubmitted(
        address indexed user,
        uint256 indexed index,
        address indexed submitter,
        uint8 attempt
    );

    /// @notice Emitted when an acknowledgement guess is verified as correct: the message was received and decrypted
    /// @param user The deceased sender's address
    /// @param index The message index
    /// @param claimer The claimer of record, credited with delivery
    event RecipientAcknowledged(address indexed user, uint256 indexed index, address indexed claimer);

    /// @notice Emitted when a pending acknowledgement guess timed out and was cleared (counted as failed)
    /// @param user The deceased sender's address
    /// @param index The message index
    event AcknowledgementExpired(address indexed user, uint256 indexed index);

    /// @notice Emitted when a signed recipient receipt is verified (SemiPassive mode)
    /// @param user The deceased sender's address
    /// @param index The message index
    /// @param claimer The claimer of record, credited with delivery
    /// @param recipient The recipient address that signed the receipt
    event ReceiptProven(address indexed user, uint256 indexed index, address indexed claimer, address recipient);

    // solhint-disable gas-indexed-events
    /// @notice Emitted when an acknowledgement guess is verified as wrong
    /// @param user The deceased sender's address
    /// @param index The message index
    /// @param attempts Attempts used so far
    event AcknowledgementRejected(address indexed user, uint256 indexed index, uint8 attempts);
    // solhint-enable gas-indexed-events

    /// @notice Emitted when an address obtains the released data of a delivered message for re-delivery (no reward)
    /// @param user The deceased sender's address
    /// @param index The message index
    /// @param deliverer The address granted decryption access to the released data
    event RedeliveryGranted(address indexed user, uint256 indexed index, address indexed deliverer);

    /// @notice Sets the contract owner
    constructor(address initialOwner) Ownable(initialOwner) {} // solhint-disable-line no-empty-blocks

    // --- User lifecycle constants ---
    uint64 internal constant DEFAULT_CHECKIN = 30 days;
    uint64 internal constant DEFAULT_GRACE = 7 days;

    // --- Message constants ---
    /// @notice Maximum email byte length (emails are padded to this length to prevent length leakage)
    // Reduced from 256 to fit within 2048-bit FHEVM limit (7 limbs = 1792 bits + 128 bits s = 1920 bits)
    uint32 internal constant MAX_EMAIL_BYTE_LEN = 224;
    /// @notice Maximum payload byte length (optional, for future payload padding)
    uint32 internal constant MAX_PAYLOAD_BYTE_LEN = 10240; // 10KB

    // --- Public message constants ---
    uint32 internal constant MAX_PUBLIC_MESSAGE_BYTE_LEN = 1024; // 1KB

    // --- Name constants ---
    uint32 internal constant MAX_NAME_BYTE_LEN = 128; // 4 limbs max

    // --- Passphrase hint constants ---
    uint32 internal constant MAX_HINT_BYTE_LEN = 64; // 2 limbs max

    // --- Council constants ---
    uint256 internal constant MAX_COUNCIL_SIZE = 20;

    // --- Reward constants ---
    uint256 internal constant MAX_RECIPIENTS = 20;

    /// @notice Time window for a claimer to submit delivery proofs before claim can be reset
    uint64 internal constant DELIVERY_DEADLINE = 72 hours;

    /// @notice Acknowledgement guesses per batch. A claim starts with one batch; after a full batch the
    ///         claimer waits ACK_COOLDOWN for the next one. resetClaim starts the next claimer afresh.
    uint8 internal constant MAX_ACK_ATTEMPTS = 3;

    /// @notice Wait between batches of acknowledgement guesses. With DELIVERY_DEADLINE = 72h a claimer gets
    ///         at least three batches inside its exclusive window (t = 0, 24h, 48h), enough to recover from
    ///         mistakes, while bounding online guesses to a few per day. It never blocks resets or claims.
    uint64 internal constant ACK_COOLDOWN = 24 hours;

    /// @notice A pending acknowledgement older than this can be cleared by anyone (counted as failed), so a
    ///         KMS that never answers cannot block resetClaim or further guesses. KMS public decryption
    ///         normally answers within minutes; 6h tolerates relayer outages and stays well inside 72h.
    uint64 internal constant ACK_PENDING_TIMEOUT = 6 hours;

    /// @notice EIP-712 type of the SemiPassive receipt signed by the recipient
    bytes32 internal constant RECEIPT_TYPEHASH =
        // solhint-disable-next-line gas-small-strings
        keccak256("Receipt(address owner,uint256 messageIndex,bytes32 commitment,address claimer)");

    /// @notice Internal helper to reset grace vote state for a user
    /// @param user The user whose grace vote state should be reset
    function _resetGraceVote(address user) internal {
        GraceVote storage vote = graceVotes[user];
        CouncilMember[] storage council = councils[user];
        uint256 length = council.length;
        for (uint256 i = 0; i < length; ) {
            address m = council[i].member;
            delete vote.hasVoted[m];
            delete vote.votedAlive[m];
            unchecked {
                ++i;
            }
        }
        vote.aliveVotes = 0;
        vote.deadVotes = 0;
        vote.decided = false;
        vote.decisionAlive = false;
    }

    /// @notice Internal helper to reset encrypted grace vote state for a user
    /// @param user The user whose encrypted grace vote state should be reset
    function _resetEncryptedGraceVote(address user) internal {
        EncryptedGraceVote storage evote = encryptedGraceVotes[user];
        CouncilMember[] storage council = councils[user];
        uint256 length = council.length;
        for (uint256 i = 0; i < length; ) {
            address m = council[i].member;
            delete evote.hasAttempted[m];
            // Reset per-voter encrypted contributions to uninitialized state
            evote.voterAliveContrib[m] = euint8.wrap(0);
            evote.voterDeadContrib[m] = euint8.wrap(0);
            unchecked {
                ++i;
            }
        }
        evote.encAliveSum = euint8.wrap(0);
        evote.encDeadSum = euint8.wrap(0);
        evote.encResult = euint8.wrap(0);
        evote.uniqueAttempts = 0;
        evote.decryptionRequested = false;
        evote.decryptedResult = 0;
        evote.resultVerified = false;
        evote.decided = false;
        evote.decisionAlive = false;
    }

    /// @notice Restricts call to registered users only
    modifier onlyRegistered(address user) {
        if (users[user].lastCheckIn == 0) revert NotRegistered();
        _;
    }
}
