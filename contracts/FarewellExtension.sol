// SPDX-License-Identifier: BSD-3-Clause-Clear
pragma solidity 0.8.27;

import {FHE, euint256, euint128, euint64, euint32, euint8, ebool, externalEuint128, externalEuint256, externalEuint64, externalEuint32, externalEuint8} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaConfig} from "@fhevm/solidity/config/ZamaConfig.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {FarewellStorage, IConfidentialERC20, IGroth16Verifier} from "./FarewellStorage.sol";

/// @title FarewellExtension - Extension contract for council, rewards, ZK proofs, and admin
/// @author Farewell Protocol
/// @notice Deployed as a separate contract. Farewell's fallback() delegates unknown calls here
///         via delegatecall, so all storage reads/writes happen in Farewell's storage context.
///         Both contracts inherit FarewellStorage to guarantee identical storage layouts.
contract FarewellExtension is FarewellStorage {
    using SafeERC20 for IERC20;

    /// @notice Constructor sets initial owner and coprocessor config
    /// @param initialOwner The address that will own this contract (must match Farewell's owner)
    constructor(address initialOwner) FarewellStorage(initialOwner) {
        // Initialize FHEVM coprocessor using ZamaConfig (v0.9 - auto-resolves by chainId)
        FHE.setCoprocessor(ZamaConfig.getEthereumCoprocessorConfig());
    }

    // --- Council functions ---

    /// @notice Check if a user is currently in their grace period
    /// @param u Storage reference to the user
    /// @return True if the user is in grace period
    function _isInGracePeriod(User storage u) internal view returns (bool) {
        uint256 checkInEnd = uint256(u.lastCheckIn) + uint256(u.checkInPeriod);
        uint256 graceEnd = checkInEnd + uint256(u.gracePeriod);
        return block.timestamp > checkInEnd && !(block.timestamp > graceEnd);
    }

    /// @notice Send a council invitation (replaces immediate add)
    /// @dev Creates a pending invitation. The invitee must call acceptCouncilInvitation to join.
    ///      Invitee must have acceptingInvitations enabled, otherwise reverts.
    /// @param member The address to invite as council member
    function addCouncilMember(address member) external onlyRegistered(msg.sender) {
        if (_isInGracePeriod(users[msg.sender])) revert CouncilFrozenDuringGrace();
        if (member == address(0)) revert InvalidMember();
        if (member == msg.sender) revert CannotAddSelf();
        if (!acceptingInvitations[member]) revert InvitationsNotAccepted();
        if (councilMembers[msg.sender][member]) revert AlreadyCouncilMember();
        if (pendingInvitations[msg.sender][member]) revert InvitationAlreadyPending();
        if (!(councils[msg.sender].length < MAX_COUNCIL_SIZE)) revert CouncilFull();

        pendingInvitations[msg.sender][member] = true;
        pendingInviters[member].push(msg.sender);
        pendingSentInvitees[msg.sender].push(member);

        emit CouncilInvitationSent(msg.sender, member);
    }

    /// @notice Accept a pending council invitation
    /// @dev Called by the invitee. Grants mutual FHE ACLs on encrypted names.
    /// @param inviter The address that sent the invitation
    function acceptCouncilInvitation(address inviter) external {
        if (!pendingInvitations[inviter][msg.sender]) revert NoSuchInvitation();
        User storage inviterUser = users[inviter];
        if (inviterUser.lastCheckIn == 0) revert NotRegistered();
        if (inviterUser.deceased) revert UserDeceased();
        if (!(councils[inviter].length < MAX_COUNCIL_SIZE)) revert CouncilFull();

        _removePendingInvitation(inviter, msg.sender);

        councils[inviter].push(CouncilMember({member: msg.sender, joinedAt: uint64(block.timestamp)}));
        councilMembers[inviter][msg.sender] = true;
        memberToUsers[msg.sender].push(inviter);

        // Mutual ACL grants: invitee can decrypt inviter's name
        _allowNameLimbsExt(inviter, msg.sender);
        // Inviter can decrypt invitee's name (if invitee is registered)
        if (users[msg.sender].lastCheckIn != 0) {
            _allowNameLimbsExt(msg.sender, inviter);
        }

        emit CouncilInvitationAccepted(inviter, msg.sender);
        emit CouncilMemberAdded(inviter, msg.sender);
    }

    /// @notice Decline a pending council invitation
    /// @dev Called by the invitee
    /// @param inviter The address that sent the invitation
    function declineCouncilInvitation(address inviter) external {
        if (!pendingInvitations[inviter][msg.sender]) revert NoSuchInvitation();
        _removePendingInvitation(inviter, msg.sender);
        emit CouncilInvitationDeclined(inviter, msg.sender);
    }

    /// @notice Cancel a pending council invitation
    /// @dev Called by the inviter
    /// @param member The address the invitation was sent to
    function cancelCouncilInvitation(address member) external {
        if (!pendingInvitations[msg.sender][member]) revert NoSuchInvitation();
        _removePendingInvitation(msg.sender, member);
        emit CouncilInvitationCancelled(msg.sender, member);
    }

    /// @notice Remove a council member (can be called by user only)
    /// @param member The address to remove from council
    function removeCouncilMember(address member) external onlyRegistered(msg.sender) {
        if (!councilMembers[msg.sender][member]) revert NotCouncilMember();
        if (users[msg.sender].lastCheckIn != 0 && _isInGracePeriod(users[msg.sender]))
            revert CouncilFrozenDuringGrace();

        CouncilMember[] storage council = councils[msg.sender];
        uint256 length = council.length;

        for (uint256 i = 0; i < length; ) {
            if (council[i].member == member) {
                // Remove from array (swap with last element)
                if (i < length - 1) {
                    council[i] = council[length - 1];
                }
                council.pop();
                councilMembers[msg.sender][member] = false;

                // Clear stale vote if member voted during an active grace vote
                GraceVote storage vote = graceVotes[msg.sender];
                if (vote.hasVoted[member]) {
                    if (vote.votedAlive[member]) {
                        --vote.aliveVotes;
                    } else {
                        --vote.deadVotes;
                    }
                    delete vote.hasVoted[member];
                    delete vote.votedAlive[member];
                }

                // Clear stale encrypted vote data if member had voted
                EncryptedGraceVote storage evote = encryptedGraceVotes[msg.sender];
                if (evote.hasAttempted[member]) {
                    if (FHE.isInitialized(evote.voterAliveContrib[member])) {
                        if (FHE.isInitialized(evote.encAliveSum)) {
                            evote.encAliveSum = FHE.sub(evote.encAliveSum, evote.voterAliveContrib[member]);
                            evote.encDeadSum = FHE.sub(evote.encDeadSum, evote.voterDeadContrib[member]);
                            FHE.allowThis(evote.encAliveSum);
                            FHE.allowThis(evote.encDeadSum);
                        }
                    }
                    delete evote.hasAttempted[member];
                    evote.voterAliveContrib[member] = euint8.wrap(0);
                    evote.voterDeadContrib[member] = euint8.wrap(0);
                    if (evote.uniqueAttempts > 0) {
                        --evote.uniqueAttempts;
                    }
                }

                // Remove from reverse index
                _removeFromMemberToUsers(member, msg.sender);

                emit CouncilMemberRemoved(msg.sender, member);
                return;
            }
            unchecked {
                ++i;
            }
        }
        revert MemberNotFound();
    }

    /// @notice Internal helper to remove user from memberToUsers reverse index
    /// @param member The council member address
    /// @param userAddr The user address to remove from the member's list
    function _removeFromMemberToUsers(address member, address userAddr) internal {
        address[] storage userList = memberToUsers[member];
        uint256 length = userList.length;
        for (uint256 i = 0; i < length; ) {
            if (userList[i] == userAddr) {
                if (i < length - 1) {
                    userList[i] = userList[length - 1];
                }
                userList.pop();
                return;
            }
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Internal helper to clean up pending invitation state
    /// @param inviter The invitation sender
    /// @param invitee The invitation recipient
    function _removePendingInvitation(address inviter, address invitee) internal {
        pendingInvitations[inviter][invitee] = false;

        // Swap-and-pop inviter from pendingInviters[invitee]
        address[] storage inviters = pendingInviters[invitee];
        uint256 len = inviters.length;
        for (uint256 i = 0; i < len; ) {
            if (inviters[i] == inviter) {
                if (i < len - 1) {
                    inviters[i] = inviters[len - 1];
                }
                inviters.pop();
                break;
            }
            unchecked { ++i; }
        }

        // Swap-and-pop invitee from pendingSentInvitees[inviter]
        address[] storage invitees = pendingSentInvitees[inviter];
        len = invitees.length;
        for (uint256 i = 0; i < len; ) {
            if (invitees[i] == invitee) {
                if (i < len - 1) {
                    invitees[i] = invitees[len - 1];
                }
                invitees.pop();
                break;
            }
            unchecked { ++i; }
        }
    }

    /// @notice Grant FHE decryption access on a user's encrypted name limbs
    /// @dev Mirrors _allowNameLimbs in Farewell.sol — needed because FarewellExtension
    ///      does not inherit Farewell (it runs via delegatecall with shared storage).
    function _allowNameLimbsExt(address user, address allowee) internal {
        EncryptedString storage enc = users[user].encryptedName;
        for (uint256 i = 0; i < enc.limbs.length; ) {
            FHE.allow(enc.limbs[i], allowee);
            unchecked { ++i; }
        }
    }

    /// @notice Apply a majority-alive council decision: restart the check-in timer and mark finalAlive
    /// @dev The decision is not permanent. It expires when the restarted check-in period lapses:
    ///      the user re-enters grace, the council may vote again, and markDeceased applies after grace.
    /// @param user The user whose status is being decided
    /// @param u Storage reference to the user
    /// @param vote Storage reference to the grace vote
    function _applyAliveDecision(address user, User storage u, GraceVote storage vote) internal {
        vote.decided = true;
        vote.decisionAlive = true;
        u.lastCheckIn = uint64(block.timestamp);
        u.finalAlive = true;
        emit StatusDecided(user, true);
        emit Ping(user, u.lastCheckIn);
    }

    /// @notice Apply a majority-dead council decision: mark user as deceased
    /// @param user The user whose status is being decided
    /// @param u Storage reference to the user
    /// @param vote Storage reference to the grace vote
    function _applyDeadDecision(address user, User storage u, GraceVote storage vote) internal {
        vote.decided = true;
        vote.decisionAlive = false;
        u.deceased = true;
        // Council-triggered transition: no notifier, hence no exclusivity window.
        // The deciding voter gets no claim priority; claims open to all at once.
        u.notifier = Notifier({notificationTime: uint64(block.timestamp), notifierAddress: address(0)});
        emit StatusDecided(user, false);
        emit Deceased(user, uint64(block.timestamp), address(0));
    }

    /// @notice Validate grace period voting preconditions and record a vote
    /// @param user The user being voted on
    /// @param u Storage reference to the user
    /// @param vote Storage reference to the grace vote
    /// @param voteAlive True if voting alive, false if voting dead
    function _recordGraceVote(address user, User storage u, GraceVote storage vote, bool voteAlive) internal {
        if (u.deceased) revert UserDeceased();

        uint256 checkInEnd = uint256(u.lastCheckIn) + uint256(u.checkInPeriod);
        uint256 graceEnd = checkInEnd + uint256(u.gracePeriod);
        if (!(block.timestamp > checkInEnd)) {
            // Still inside the check-in period restarted by an alive decision
            if (u.finalAlive) revert VoteAlreadyDecided();
            revert NotInGracePeriod();
        }
        if (!(block.timestamp < graceEnd + 1)) revert GracePeriodEnded();

        // A previous alive decision has expired: this is a new grace period, so start a fresh vote
        if (u.finalAlive) {
            u.finalAlive = false;
            _resetGraceVote(user);
        }

        if (vote.decided) revert VoteAlreadyDecided();
        if (vote.hasVoted[msg.sender]) revert AlreadyVoted();

        vote.hasVoted[msg.sender] = true;
        vote.votedAlive[msg.sender] = voteAlive;

        if (voteAlive) {
            ++vote.aliveVotes;
        } else {
            ++vote.deadVotes;
        }

        emit GraceVoteCast(user, msg.sender, voteAlive);
    }

    /// @notice Vote on a user's status during grace period (plaintext mode only)
    /// @param user The user to vote on
    /// @param voteAlive True to vote the user is alive, false to vote dead
    function voteOnStatus(address user, bool voteAlive) external onlyRegistered(user) {
        if (users[user].encryptedVoting) revert EncryptedVotingMode();
        if (!councilMembers[user][msg.sender]) revert NotCouncilMember();

        User storage u = users[user];
        GraceVote storage vote = graceVotes[user];
        _recordGraceVote(user, u, vote, voteAlive);

        uint256 majority = (councils[user].length / 2) + 1;
        if (!(vote.aliveVotes < majority)) {
            _applyAliveDecision(user, u, vote);
        } else if (!(vote.deadVotes < majority)) {
            _applyDeadDecision(user, u, vote);
        }
    }

    // --- Encrypted council voting (FHEVM) ---

    /// @notice Cast an encrypted vote on a user's status during grace period
    /// @dev Vote values: 1=alive, 2=not-alive. Invalid values (not 1 or 2) are silently ignored.
    ///      Voters can re-submit to replace their previous vote (enables recovery from invalid submissions).
    ///      Known limitation: vote replacement combined with plaintext hasAttempted/uniqueAttempts enables
    ///      a timing attack where a voter observes others' events and strategically replaces their vote.
    ///      Accepted for PoC since council members are trusted. See docs/council-system.md §8.6.
    /// @param user The user to vote on
    /// @param encVote FHE-encrypted vote value
    /// @param inputProof The FHE input proof for the encrypted vote
    function voteOnStatusEncrypted(
        address user,
        externalEuint8 encVote,
        bytes calldata inputProof
    ) external onlyRegistered(user) {
        if (!users[user].encryptedVoting) revert PlaintextVotingMode();
        if (!councilMembers[user][msg.sender]) revert NotCouncilMember();

        User storage u = users[user];
        if (u.deceased) revert UserDeceased();

        // Validate grace period
        uint256 checkInEnd = uint256(u.lastCheckIn) + uint256(u.checkInPeriod);
        uint256 graceEnd = checkInEnd + uint256(u.gracePeriod);
        if (!(block.timestamp > checkInEnd)) {
            // Still inside the check-in period restarted by an alive decision
            if (u.finalAlive) revert VoteAlreadyDecided();
            revert NotInGracePeriod();
        }
        if (!(block.timestamp < graceEnd + 1)) revert GracePeriodEnded();

        // A previous alive decision has expired: this is a new grace period, so start a fresh vote
        if (u.finalAlive) {
            u.finalAlive = false;
            _resetEncryptedGraceVote(user);
        }

        EncryptedGraceVote storage evote = encryptedGraceVotes[user];
        if (evote.decided) revert VoteAlreadyDecided();
        if (evote.decryptionRequested) revert DecryptionAlreadyRequested();

        // Verify and internalize the encrypted vote
        euint8 vote = FHE.fromExternal(encVote, inputProof);
        FHE.allowThis(vote);

        // Compute contributions: only 1 (alive) or 2 (dead) produce non-zero values
        ebool isAlive = FHE.eq(vote, FHE.asEuint8(1));
        ebool isDead = FHE.eq(vote, FHE.asEuint8(2));
        euint8 aliveContrib = FHE.select(isAlive, FHE.asEuint8(1), FHE.asEuint8(0));
        euint8 deadContrib = FHE.select(isDead, FHE.asEuint8(1), FHE.asEuint8(0));

        // Subtract previous contribution if exists (replacement semantics)
        if (FHE.isInitialized(evote.voterAliveContrib[msg.sender])) {
            evote.encAliveSum = FHE.sub(evote.encAliveSum, evote.voterAliveContrib[msg.sender]);
            evote.encDeadSum = FHE.sub(evote.encDeadSum, evote.voterDeadContrib[msg.sender]);
        }

        // Store new per-voter contribution
        evote.voterAliveContrib[msg.sender] = aliveContrib;
        evote.voterDeadContrib[msg.sender] = deadContrib;
        FHE.allowThis(aliveContrib);
        FHE.allowThis(deadContrib);

        // Add new contribution to sums
        if (FHE.isInitialized(evote.encAliveSum)) {
            evote.encAliveSum = FHE.add(evote.encAliveSum, aliveContrib);
            evote.encDeadSum = FHE.add(evote.encDeadSum, deadContrib);
        } else {
            evote.encAliveSum = aliveContrib;
            evote.encDeadSum = deadContrib;
        }
        FHE.allowThis(evote.encAliveSum);
        FHE.allowThis(evote.encDeadSum);

        // Track unique callers (plaintext, for triggering majority check)
        if (!evote.hasAttempted[msg.sender]) {
            evote.hasAttempted[msg.sender] = true;
            ++evote.uniqueAttempts;
        }

        emit EncryptedGraceVoteCast(user, msg.sender);

        // Auto-trigger decryption when enough unique voters have attempted
        uint256 councilSize = councils[user].length;
        uint256 majority = (councilSize / 2) + 1;
        if (evote.uniqueAttempts >= majority) {
            _requestVoteDecryption(user, evote, majority);
        }
    }

    /// @notice Internal: compute encrypted result and mark for public decryption
    /// @param user The user whose vote is being resolved
    /// @param evote Storage reference to the encrypted vote state
    /// @param majority The majority threshold
    function _requestVoteDecryption(
        address user,
        EncryptedGraceVote storage evote,
        uint256 majority
    ) internal {
        if (evote.decryptionRequested) return;

        euint8 encMajority = FHE.asEuint8(uint8(majority));

        // Check each side independently
        ebool aliveWins = FHE.ge(evote.encAliveSum, encMajority);
        ebool deadWins = FHE.ge(evote.encDeadSum, encMajority);

        // Pack result: 0=no majority, 1=alive, 2=dead
        euint8 result = FHE.select(aliveWins, FHE.asEuint8(1), FHE.asEuint8(0));
        result = FHE.select(deadWins, FHE.asEuint8(2), result);

        // Mark for public decryption (KMS signers will produce proof)
        evote.encResult = FHE.makePubliclyDecryptable(result);
        FHE.allowThis(evote.encResult);
        evote.decryptionRequested = true;

        emit VoteDecryptionRequested(user);
    }

    /// @notice Request decryption of encrypted vote result (callable by anyone)
    /// @dev Use when auto-trigger didn't fire (e.g., grace period expired with votes cast)
    /// @param user The user whose vote result should be decrypted
    function requestVoteDecryption(address user) external onlyRegistered(user) {
        User storage u = users[user];
        if (!u.encryptedVoting) revert PlaintextVotingMode();
        if (u.deceased) revert UserDeceased();

        EncryptedGraceVote storage evote = encryptedGraceVotes[user];
        if (evote.decided) revert VoteAlreadyDecided();
        if (evote.decryptionRequested) revert DecryptionAlreadyRequested();
        if (evote.uniqueAttempts == 0) revert NoVotesCast();

        uint256 majority = (councils[user].length / 2) + 1;
        _requestVoteDecryption(user, evote, majority);
    }

    /// @notice Resolve an encrypted vote by providing KMS decryption proof
    /// @param user The user whose vote is being resolved
    /// @param decryptedResult The cleartext result (0=no majority, 1=alive, 2=deceased)
    /// @param decryptionProof The KMS proof of correct decryption
    function resolveEncryptedVote(
        address user,
        uint8 decryptedResult,
        bytes calldata decryptionProof
    ) external onlyRegistered(user) {
        User storage u = users[user];
        // A late resolution must not override a timeout-based markDeceased (notifier, Deceased event)
        // nor revive a deceased user; revert before any state change.
        if (u.deceased) revert UserDeceased();
        EncryptedGraceVote storage evote = encryptedGraceVotes[user];

        if (!evote.decryptionRequested) revert DecryptionNotRequested();
        if (evote.resultVerified) revert ResultAlreadyVerified();
        if (evote.decided) revert VoteAlreadyDecided();

        // Verify KMS signatures
        bytes32[] memory handlesList = new bytes32[](1);
        handlesList[0] = euint8.unwrap(evote.encResult);

        bytes memory abiEncodedCleartexts = abi.encode(decryptedResult);
        FHE.checkSignatures(handlesList, abiEncodedCleartexts, decryptionProof);

        // Store verified result
        evote.decryptedResult = decryptedResult;
        evote.resultVerified = true;

        emit EncryptedVoteResolved(user, decryptedResult);

        // Apply decision based on result
        if (decryptedResult == 1) {
            // Alive wins
            evote.decided = true;
            evote.decisionAlive = true;
            u.lastCheckIn = uint64(block.timestamp);
            u.finalAlive = true;
            emit StatusDecided(user, true);
            emit Ping(user, u.lastCheckIn);
        } else if (decryptedResult == 2) {
            // Dead wins
            evote.decided = true;
            evote.decisionAlive = false;
            u.deceased = true;
            // Council-triggered transition: no notifier, no exclusivity window.
            u.notifier = Notifier({notificationTime: uint64(block.timestamp), notifierAddress: address(0)});
            emit StatusDecided(user, false);
            emit Deceased(user, uint64(block.timestamp), address(0));
        }
        // If decryptedResult == 0: no majority. Reset decryption state to allow more votes.
        if (decryptedResult == 0) {
            evote.decryptionRequested = false;
            evote.resultVerified = false;
            evote.decryptedResult = 0;
        }
    }

    /// @notice Toggle encrypted voting mode (cannot change during grace period)
    /// @param enabled Whether to enable encrypted council voting
    function setEncryptedVoting(bool enabled) external onlyRegistered(msg.sender) {
        User storage u = users[msg.sender];
        if (u.deceased) revert UserDeceased();
        if (_isInGracePeriod(u)) revert CouncilFrozenDuringGrace();
        u.encryptedVoting = enabled;
        emit EncryptedVotingChanged(msg.sender, enabled);
    }

    /// @notice Get user's current status
    /// @param user The user address
    /// @return status The user's current status
    /// @return graceSecondsLeft Seconds left in grace period (0 if not in grace)
    function getUserState(
        address user
    ) external view onlyRegistered(user) returns (UserStatus status, uint64 graceSecondsLeft) {
        User storage u = users[user];

        if (u.deceased) {
            return (UserStatus.Deceased, 0);
        }

        uint256 checkInEnd = uint256(u.lastCheckIn) + uint256(u.checkInPeriod);
        uint256 graceEnd = checkInEnd + uint256(u.gracePeriod);

        // An alive decision holds only until the check-in period it restarted lapses
        if (u.finalAlive && !(block.timestamp > checkInEnd)) {
            return (UserStatus.FinalAlive, 0);
        }

        if (!(block.timestamp > checkInEnd)) {
            return (UserStatus.Alive, 0);
        } else if (!(block.timestamp > graceEnd)) {
            uint64 remaining = uint64(graceEnd - block.timestamp);
            return (UserStatus.Grace, remaining);
        } else {
            // Past grace period but not yet marked deceased
            return (UserStatus.Deceased, 0);
        }
    }

    /// @notice Get all users that a member is council for
    /// @param member The council member address
    /// @return userAddresses Array of user addresses
    function getUsersForCouncilMember(address member) external view returns (address[] memory userAddresses) {
        return memberToUsers[member];
    }

    /// @notice Get council members for a user
    /// @param user The user address
    /// @return members Array of council member addresses
    /// @return joinedAts Array of join timestamps
    function getCouncilMembers(
        address user
    ) external view returns (address[] memory members, uint64[] memory joinedAts) {
        CouncilMember[] storage council = councils[user];
        uint256 length = council.length;

        members = new address[](length);
        joinedAts = new uint64[](length);

        for (uint256 i = 0; i < length; ) {
            members[i] = council[i].member;
            joinedAts[i] = council[i].joinedAt;
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Get grace vote status for a user (plaintext mode)
    /// @dev For encrypted mode, use getEncryptedGraceVoteStatus instead
    /// @param user The user address
    /// @return aliveVotes Number of alive votes (0 for encrypted mode)
    /// @return deadVotes Number of dead votes (0 for encrypted mode)
    /// @return decided Whether a decision has been reached
    /// @return decisionAlive The decision if decided (true=alive)
    function getGraceVoteStatus(
        address user
    ) external view returns (uint256 aliveVotes, uint256 deadVotes, bool decided, bool decisionAlive) {
        if (users[user].encryptedVoting) {
            EncryptedGraceVote storage evote = encryptedGraceVotes[user];
            return (0, 0, evote.decided, evote.decisionAlive);
        }
        GraceVote storage vote = graceVotes[user];
        return (vote.aliveVotes, vote.deadVotes, vote.decided, vote.decisionAlive);
    }

    /// @notice Check if a council member has voted on a user's grace period
    /// @param user The user address
    /// @param member The council member address
    /// @return hasVoted Whether the member has voted (for encrypted mode: whether they attempted)
    /// @return votedAlive How they voted (always false for encrypted mode)
    function getGraceVote(address user, address member) external view returns (bool hasVoted, bool votedAlive) {
        if (users[user].encryptedVoting) {
            EncryptedGraceVote storage evote = encryptedGraceVotes[user];
            return (evote.hasAttempted[member], false);
        }
        GraceVote storage vote = graceVotes[user];
        return (vote.hasVoted[member], vote.votedAlive[member]);
    }

    /// @notice Get encrypted grace vote status for a user
    /// @param user The user address
    /// @return uniqueAttempts Number of unique voters who have attempted
    /// @return decryptionRequested Whether decryption has been requested
    /// @return resultVerified Whether the KMS result has been verified
    /// @return decryptedResult The verified result (0=none/no majority, 1=alive, 2=deceased)
    /// @return decided Whether a decision was reached
    /// @return decisionAlive The decision (valid only if decided==true)
    function getEncryptedGraceVoteStatus(
        address user
    )
        external
        view
        returns (
            uint256 uniqueAttempts,
            bool decryptionRequested,
            bool resultVerified,
            uint8 decryptedResult,
            bool decided,
            bool decisionAlive
        )
    {
        EncryptedGraceVote storage evote = encryptedGraceVotes[user];
        return (
            evote.uniqueAttempts,
            evote.decryptionRequested,
            evote.resultVerified,
            evote.decryptedResult,
            evote.decided,
            evote.decisionAlive
        );
    }

    /// @notice Check if a user has encrypted voting enabled
    /// @param user The user address
    /// @return True if the user has encrypted voting enabled
    function getEncryptedVoting(address user) external view onlyRegistered(user) returns (bool) {
        return users[user].encryptedVoting;
    }

    /// @notice Toggle whether the caller accepts council invitations (default: false)
    /// @param accepting Whether to accept invitations
    function setAcceptingInvitations(bool accepting) external {
        acceptingInvitations[msg.sender] = accepting;
        emit AcceptingInvitationsChanged(msg.sender, accepting);
    }

    /// @notice Check if a user is accepting council invitations
    /// @param user The user address
    /// @return True if the user accepts invitations
    function getAcceptingInvitations(address user) external view returns (bool) {
        return acceptingInvitations[user];
    }

    /// @notice Get list of inviters with pending invitations for an invitee
    /// @param invitee The invitee address
    /// @return Array of inviter addresses
    function getPendingInvitationsFor(address invitee) external view returns (address[] memory) {
        return pendingInviters[invitee];
    }

    /// @notice Get list of invitees with pending invitations sent by an inviter
    /// @param inviter The inviter address
    /// @return Array of invitee addresses
    function getPendingSentInvitations(address inviter) external view returns (address[] memory) {
        return pendingSentInvitees[inviter];
    }

    // --- Rewards ---

    /// @notice Check that delivery was proven through the path of the message's delivery mode, revert if not
    /// @dev See _deliveryProven. A message without recipient hashes carries no reward and never passes.
    /// @param m Storage reference to the message
    /// @param d Storage reference to the message's delivery state
    function _assertDelivered(Message storage m, Delivery storage d) internal view {
        if (!_deliveryProven(m, d)) revert NotAllRecipientsProven();
    }

    /// @notice Reset a claimed message after the delivery deadline expires
    /// @dev Lives in the extension (reached via the core's fallback) to keep the core under
    ///      the EIP-170 size limit. Callable by anyone. The deadline is the guard. Reverts with DeliveryAlreadyProven
    ///      once delivery is proven (see _deliveryProven), and clears partial zk.email
    ///      proofs otherwise, so a new claimer cannot collect the reward on another claimer's proofs.
    ///      SECURITY: The previous claimer retains FHE.allow() grants permanently (FHEVM limitation).
    ///      They hold s but not s', so they cannot decrypt message content.
    /// @param user The deceased user's address
    /// @param index The message index to reset
    function resetClaim(address user, uint256 index) external {
        User storage u = users[user];
        if (!u.deceased) revert NotDeliverable();
        if (!(index < u.messages.length)) revert InvalidIndex();

        Message storage m = u.messages[index];
        if (!m.claimed) revert MessageNotClaimed();
        if (!(block.timestamp > uint256(m.claimedAt) + uint256(DELIVERY_DEADLINE))) revert DeliveryDeadlineNotExpired();

        // A proven delivery (all recipients via zk.email, an acknowledgement or a signed receipt) credits the
        // claimer of record: refuse the reset, since a third party could re-claim and collect the reward on
        // those proofs (the message stays open through claimForRedelivery). Also refuse while a guess is being
        // decrypted unless it timed out (then it is cleared as failed, so a KMS that never answers cannot block).
        Delivery storage d = deliveries[user][index];
        if (_deliveryProven(m, d)) revert DeliveryAlreadyProven();
        if (d.ackPending && !_clearStalePending(user, index, d)) revert AckDecryptionPending();
        // Acknowledgement attempts and cooldown are per claim: the next claimer starts afresh
        d.ackAttempts = 0;
        d.ackCooldownEnd = 0;
        // Partial proofs belong to the previous claimer; the next claimer must prove every recipient itself
        m.provenRecipientsBitmap = 0;

        address previousClaimer = m.claimedBy;
        m.claimed = false;
        m.claimedBy = address(0);
        m.claimedAt = 0;

        emit ClaimReset(user, index, previousClaimer);
    }

    /// @notice Claim reward after ALL recipients have been proven via zk-email
    /// @dev Routes by rewardType: ETH direct transfer, ERC-20 via SafeERC20, or confidential shielded transfer
    /// @param user The deceased user's address
    /// @param messageIndex The message index
    function claimReward(address user, uint256 messageIndex) external nonReentrant {
        User storage u = users[user];
        if (!u.deceased) revert UserAlive();
        if (!(messageIndex < u.messages.length)) revert InvalidIndex();

        Message storage m = u.messages[messageIndex];
        if (!m.claimed) revert MessageNotClaimed();
        if (m.claimedBy != msg.sender) revert NotClaimant();

        _assertDelivered(m, deliveries[user][messageIndex]);

        // Check if reward already claimed (prevent double claiming)
        bytes32 rewardKey = keccak256(abi.encode(user, messageIndex));
        if (rewardsClaimed[rewardKey]) revert AlreadyRewardClaimed();
        rewardsClaimed[rewardKey] = true;

        if (m.rewardType == RewardType.Eth) {
            uint256 reward = m.reward;
            if (reward == 0) revert NoReward();
            m.reward = 0;
            lockedTokenRewards[user][address(0)] -= reward;

            (bool success, ) = payable(msg.sender).call{value: reward}("");
            if (!success) revert EthTransferFailed();

            emit RewardClaimed(user, messageIndex, msg.sender, reward);
        } else if (m.rewardType == RewardType.Erc20) {
            uint256 reward = m.reward;
            if (reward == 0) revert NoReward();
            m.reward = 0;
            lockedTokenRewards[user][m.rewardToken] -= reward;

            IERC20(m.rewardToken).safeTransfer(msg.sender, reward);

            emit TokenRewardClaimed(user, messageIndex, msg.sender, m.rewardToken, reward);
        } else if (m.rewardType == RewardType.ConfidentialErc20) {
            if (!FHE.isInitialized(m.encryptedRewardAmount)) revert NoReward();
            euint64 amount = m.encryptedRewardAmount;
            m.encryptedRewardAmount = euint64.wrap(0);

            if (FHE.isInitialized(lockedConfidentialRewards[user][m.rewardToken])) {
                lockedConfidentialRewards[user][m.rewardToken] = FHE.sub(
                    lockedConfidentialRewards[user][m.rewardToken], amount
                );
                FHE.allowThis(lockedConfidentialRewards[user][m.rewardToken]);
            }

            // Shielded delivery: transfer confidential tokens directly
            if (!IConfidentialERC20(m.rewardToken).transfer(msg.sender, amount)) revert ConfidentialTransferFailed();

            emit ConfidentialRewardClaimed(user, messageIndex, msg.sender, m.rewardToken, true);
        } else {
            revert NoReward();
        }
    }

    /// @notice Claim confidential reward as plaintext tokens (step 1: request decryption)
    /// @param user The deceased user's address
    /// @param messageIndex The message index
    function claimRewardUnshielded(address user, uint256 messageIndex) external nonReentrant {
        User storage u = users[user];
        if (!u.deceased) revert UserAlive();
        if (!(messageIndex < u.messages.length)) revert InvalidIndex();

        Message storage m = u.messages[messageIndex];
        if (!m.claimed) revert MessageNotClaimed();
        if (m.claimedBy != msg.sender) revert NotClaimant();
        if (m.rewardType != RewardType.ConfidentialErc20) revert InvalidRewardType();
        if (!FHE.isInitialized(m.encryptedRewardAmount)) revert NoReward();

        _assertDelivered(m, deliveries[user][messageIndex]);

        bytes32 rewardKey = keccak256(abi.encode(user, messageIndex));
        if (rewardsClaimed[rewardKey]) revert AlreadyRewardClaimed();
        rewardsClaimed[rewardKey] = true;

        // Mark encrypted amount for public decryption
        euint64 amount = m.encryptedRewardAmount;
        m.encryptedRewardAmount = euint64.wrap(0);

        if (FHE.isInitialized(lockedConfidentialRewards[user][m.rewardToken])) {
            lockedConfidentialRewards[user][m.rewardToken] = FHE.sub(
                lockedConfidentialRewards[user][m.rewardToken], amount
            );
            FHE.allowThis(lockedConfidentialRewards[user][m.rewardToken]);
        }

        euint64 decryptableAmount = FHE.makePubliclyDecryptable(amount);
        FHE.allowThis(decryptableAmount);

        bytes32 claimKey = keccak256(abi.encode(user, messageIndex, msg.sender));
        pendingUnshieldedClaims[claimKey] = PendingUnshieldedClaim({
            claimer: msg.sender,
            cToken: m.rewardToken,
            encAmount: decryptableAmount,
            decryptionRequested: true,
            executed: false
        });
    }

    /// @notice Execute unshielded claim after KMS decryption (step 2)
    /// @param user The deceased user's address
    /// @param messageIndex The message index
    /// @param decryptedAmount The plaintext reward amount
    /// @param decryptionProof The KMS proof of correct decryption
    function executeUnshieldedClaim(
        address user,
        uint256 messageIndex,
        uint64 decryptedAmount,
        bytes calldata decryptionProof
    ) external nonReentrant {
        bytes32 claimKey = keccak256(abi.encode(user, messageIndex, msg.sender));
        PendingUnshieldedClaim storage pending = pendingUnshieldedClaims[claimKey];

        if (!pending.decryptionRequested) revert DecryptionNotRequested();
        if (pending.executed) revert AlreadyRewardClaimed();
        if (pending.claimer != msg.sender) revert NotClaimant();

        // Verify KMS signatures
        bytes32[] memory handlesList = new bytes32[](1);
        handlesList[0] = euint64.unwrap(pending.encAmount);
        bytes memory abiEncodedCleartexts = abi.encode(decryptedAmount);
        FHE.checkSignatures(handlesList, abiEncodedCleartexts, decryptionProof);

        pending.executed = true;

        // Get underlying token from confidential wrapper
        address underlying = IConfidentialERC20(pending.cToken).underlying();
        IERC20(underlying).safeTransfer(msg.sender, uint256(decryptedAmount));

        emit ConfidentialRewardClaimed(user, messageIndex, msg.sender, pending.cToken, false);
    }

    // --- ZK-Email Proof Delivery ---

    /// @notice Prove delivery to a single recipient (can be called multiple times for multi-recipient)
    /// @param user The deceased user's address
    /// @param messageIndex The message index
    /// @param recipientIndex The recipient index within the message's recipientEmailHashes array
    /// @param proof The zk-email Groth16 proof
    function proveDelivery(
        address user,
        uint256 messageIndex,
        uint256 recipientIndex,
        ZkEmailProof calldata proof
    ) external {
        User storage u = users[user];
        if (!u.deceased) revert UserAlive();
        if (!(messageIndex < u.messages.length)) revert InvalidIndex();

        Message storage m = u.messages[messageIndex];
        if (!m.claimed) revert MessageNotClaimed();
        if (m.claimedBy != msg.sender) revert NotClaimant();
        if (deliveries[user][messageIndex].mode != DeliveryMode.Passive) revert WrongDeliveryMode();
        if (!(recipientIndex < m.recipientEmailHashes.length)) revert InvalidIndex();

        // Check not already proven for this recipient
        if ((m.provenRecipientsBitmap & (1 << recipientIndex)) != 0) revert AlreadyProven();

        // Verify proof
        if (!_verifyZkEmailProof(proof, m, recipientIndex, user)) revert InvalidProof();

        // Mark recipient as proven
        m.provenRecipientsBitmap |= (1 << recipientIndex);

        emit DeliveryProven(user, messageIndex, recipientIndex, msg.sender);
    }

    /// @notice Internal function to verify zk-email proof
    /// @param proof The Groth16 proof to verify
    /// @param m The message storage reference
    /// @param recipientIndex The recipient index to verify
    /// @param senderAddress The address of the message sender (deceased user)
    /// @return True if the proof is valid
    function _verifyZkEmailProof(
        ZkEmailProof calldata proof,
        Message storage m,
        uint256 recipientIndex,
        address senderAddress
    ) internal view returns (bool) {
        // Public signals layout (zk-email circuit):
        // [0] = Poseidon hash of recipient email (TO field)
        // [1] = DKIM public key hash
        // [2] = Delivery commitment: Poseidon hash of the package line in the email body
        // [3] = Sender address (uint256 cast of the deceased user's address)

        // 1. Verify minimum number of public signals
        if (proof.publicSignals.length < 4) {
            return false;
        }

        // 2. Verify recipient email hash matches stored commitment
        if (bytes32(proof.publicSignals[0]) != m.recipientEmailHashes[recipientIndex]) {
            return false;
        }

        // 3. Verify DKIM key is trusted (using global domain for now)
        if (!_isTrustedDkimKey(proof.publicSignals[1])) {
            return false;
        }

        // 4. Verify the emailed delivery package matches the sender's commitment.
        //    The package contains the key share s, so a valid proof implies that
        //    the DKIM-signed body delivered s (not just public metadata).
        if (bytes32(proof.publicSignals[2]) != m.deliveryCommitment) {
            return false;
        }

        // 5. Verify sender address matches the deceased user
        if (proof.publicSignals[3] != uint256(uint160(senderAddress))) {
            return false;
        }

        // 6. Verify Groth16 proof
        if (zkEmailVerifier == address(0)) revert VerifierNotConfigured();
        return IGroth16Verifier(zkEmailVerifier).verifyProof(proof.pA, proof.pB, proof.pC, proof.publicSignals);
    }

    /// @notice Check if a DKIM public key hash is trusted
    /// @param pubkeyHash The DKIM public key hash to check
    /// @return True if the key hash is trusted
    function _isTrustedDkimKey(uint256 pubkeyHash) internal view returns (bool) {
        // Check against global trusted keys (bytes32(0) represents global/any domain)
        return trustedDkimKeys[bytes32(0)][pubkeyHash];
    }

    // --- Delivery modes: combined registration, Active acknowledgement, SemiPassive signed receipt ---

    /// @notice Add a message and set its delivery mode in one transaction (one wallet confirmation)
    /// @dev `addCall` is the ABI-encoded call to one of the core's add functions (addMessage with or without
    ///      hint, addMessageWithReward with or without hint, addMessageWithConfidentialReward). It runs through
    ///      a delegatecall to the core's own code (address(this) is the core, since this extension executes via
    ///      the core's fallback), so msg.sender, msg.value and every check and storage write are exactly those
    ///      of the direct call; the core does not grow. The delivery mode is then set as in setDeliveryMode.
    /// @param addCall ABI-encoded core add call (selector + arguments)
    /// @param mode The delivery mode
    /// @param recipientCommitment SemiPassive commitment theta
    /// @param encSecret FHE-encrypted a (Active) or psi (SemiPassive); separate input from the message's
    /// @param inputProof FHE input proof for encSecret
    /// @return index The index of the new message
    function addMessageWithDelivery(
        bytes calldata addCall,
        DeliveryMode mode,
        bytes32 recipientCommitment,
        externalEuint128 encSecret,
        bytes calldata inputProof
    ) external payable returns (uint256 index) {
        bytes4 sel = bytes4(addCall);
        if (
            sel != bytes4(keccak256("addMessage(bytes32[],bytes32,bytes32,bytes,bytes,string,string)")) &&
            sel != bytes4(keccak256("addMessage(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,bytes)")) &&
            sel != bytes4(keccak256(
                "addMessageWithReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,address,uint256)"
            )) &&
            sel != bytes4(keccak256(
                "addMessageWithReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,bytes,bytes32[],bytes32,address,uint256)"
            )) &&
            sel != bytes4(keccak256(
                "addMessageWithConfidentialReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,address,bytes32,bytes)"
            ))
        ) revert InvalidAddCall();
        (bool ok, bytes memory ret) = address(this).delegatecall(addCall);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
        index = abi.decode(ret, (uint256));
        _configureDelivery(index, users[msg.sender].messages[index], mode, recipientCommitment, encSecret, inputProof);
    }

    /// @notice Set how delivery of a message must be proven (sender only, while alive, message not claimed/revoked)
    /// @dev Same rules as editMessage. Active: `encSecret` is a = SHAKE128("farewell-ack-v1" || sk)[0..16) as a
    ///      128-bit big-endian integer, bound to the current message hash (after an edit, set it again).
    ///      SemiPassive: `recipientCommitment` is theta = keccak256(abi.encode(uint256(psi), recipient)) and
    ///      `encSecret` is psi. Passive: pass zeros and an empty proof.
    /// @param index The message index
    /// @param mode The delivery mode
    /// @param recipientCommitment SemiPassive commitment theta
    /// @param encSecret FHE-encrypted a (Active) or psi (SemiPassive)
    /// @param inputProof FHE input proof for encSecret
    function setDeliveryMode(
        uint256 index,
        DeliveryMode mode,
        bytes32 recipientCommitment,
        externalEuint128 encSecret,
        bytes calldata inputProof
    ) external onlyRegistered(msg.sender) {
        User storage u = users[msg.sender];
        if (u.deceased) revert UserDeceased();
        if (!(index < u.messages.length)) revert InvalidIndex();
        Message storage m = u.messages[index];
        if (m.revoked) revert MessageWasRevoked();
        if (m.claimed) revert AlreadyClaimed();
        _configureDelivery(index, m, mode, recipientCommitment, encSecret, inputProof);
    }

    /// @notice Store the delivery mode and its secret for the caller's message
    function _configureDelivery(
        uint256 index,
        Message storage m,
        DeliveryMode mode,
        bytes32 recipientCommitment,
        externalEuint128 encSecret,
        bytes calldata inputProof
    ) internal {
        Delivery storage d = deliveries[msg.sender][index];
        d.mode = mode;
        d.ackSecret = euint128.wrap(0);
        d.ackMessageHash = bytes32(0);
        d.recipientCommitment = bytes32(0);
        d.receiptSalt = euint128.wrap(0);
        if (mode != DeliveryMode.Passive) {
            euint128 v = FHE.fromExternal(encSecret, inputProof);
            FHE.allowThis(v);
            FHE.allow(v, msg.sender);
            if (mode == DeliveryMode.Active) {
                d.ackSecret = v;
                d.ackMessageHash = m.hash;
            } else {
                if (recipientCommitment == bytes32(0)) revert ReceiptNotSet();
                d.recipientCommitment = recipientCommitment;
                d.receiptSalt = v;
            }
        }
        emit DeliveryModeSet(msg.sender, index, mode);
    }

    /// @notice Load a claimed message for a delivery proof by its claimer of record
    function _claimedByCaller(
        address user,
        uint256 index,
        DeliveryMode mode
    ) internal view returns (Message storage m, Delivery storage d) {
        User storage u = users[user];
        if (!u.deceased) revert NotDeliverable();
        if (!(index < u.messages.length)) revert InvalidIndex();
        m = u.messages[index];
        if (m.revoked) revert MessageWasRevoked();
        if (!m.claimed) revert MessageNotClaimed();
        if (m.claimedBy != msg.sender) revert NotClaimant();
        d = deliveries[user][index];
        if (d.mode != mode) revert WrongDeliveryMode();
    }

    /// @notice Clear a pending acknowledgement older than ACK_PENDING_TIMEOUT (the attempt stays counted)
    /// @return cleared Whether the pending guess was stale and has been cleared
    function _clearStalePending(address user, uint256 index, Delivery storage d) internal returns (bool cleared) {
        if (block.timestamp > uint256(d.ackPendingSince) + uint256(ACK_PENDING_TIMEOUT)) {
            d.ackPending = false;
            emit AcknowledgementExpired(user, index);
            return true;
        }
        return false;
    }

    /// @notice Clear a pending acknowledgement that the KMS did not resolve within ACK_PENDING_TIMEOUT
    /// @dev Callable by anyone. The attempt counts as failed; a late KMS result is then refused.
    /// @param user The deceased sender's address
    /// @param index The message index
    function expireAcknowledgement(address user, uint256 index) external {
        Delivery storage d = deliveries[user][index];
        if (!d.ackPending) revert DecryptionNotRequested();
        if (!_clearStalePending(user, index, d)) revert AckNotExpired();
    }

    /// @notice Submit an encrypted acknowledgement guess for a claimed message (Active mode)
    /// @dev Only the claimer of record may submit. The recipient, who needs no wallet, encrypts the input
    ///      for the claimer's address (FHEVM input proofs are bound to contract and sender) and hands it to
    ///      the claimer; a recipient that claimed the message itself submits directly. Third parties cannot
    ///      burn the claimer's attempts. Only FHE.eq(ackSecret, guess) is made publicly decryptable.
    ///      One guess pending at a time (cleared after ACK_PENDING_TIMEOUT); MAX_ACK_ATTEMPTS guesses per
    ///      batch, a new batch after ACK_COOLDOWN. Nothing here gates claim, retrieve or resetClaim.
    /// @param user The deceased sender's address
    /// @param index The message index
    /// @param encGuess FHE-encrypted guess of the acknowledgement secret
    /// @param inputProof FHE input proof for encGuess
    function acknowledgeReceipt(
        address user,
        uint256 index,
        externalEuint128 encGuess,
        bytes calldata inputProof
    ) external {
        (Message storage m, Delivery storage d) = _claimedByCaller(user, index, DeliveryMode.Active);
        if (!FHE.isInitialized(d.ackSecret) || d.ackMessageHash != m.hash) revert AckNotSet();
        if (d.acknowledged) revert AlreadyAcknowledged();
        if (d.ackPending && !_clearStalePending(user, index, d)) revert AckDecryptionPending();
        if (!(d.ackAttempts < MAX_ACK_ATTEMPTS)) {
            if (block.timestamp < d.ackCooldownEnd) revert AckCooldown();
            d.ackAttempts = 0; // new batch
        }

        euint128 guess = FHE.fromExternal(encGuess, inputProof);
        ebool eq = FHE.makePubliclyDecryptable(FHE.eq(d.ackSecret, guess));
        FHE.allowThis(eq);
        d.ackPendingResult = eq;
        d.ackPending = true;
        d.ackPendingSince = uint64(block.timestamp);
        uint8 n = ++d.ackAttempts;
        if (n == MAX_ACK_ATTEMPTS) d.ackCooldownEnd = uint64(block.timestamp) + ACK_COOLDOWN;

        emit AcknowledgementSubmitted(user, index, msg.sender, n);
    }

    /// @notice Resolve the pending acknowledgement guess with the KMS public decryption proof (callable by anyone)
    /// @dev On a match the message counts as delivered for its claimer of record: claimReward pays the
    ///      claimer and resetClaim is refused.
    /// @param user The deceased sender's address
    /// @param index The message index
    /// @param matched The decrypted value of FHE.eq(ackSecret, guess)
    /// @param decryptionProof The KMS proof of correct decryption
    function resolveAcknowledgement(
        address user,
        uint256 index,
        bool matched,
        bytes calldata decryptionProof
    ) external {
        Delivery storage d = deliveries[user][index];
        if (!d.ackPending) revert DecryptionNotRequested();

        bytes32[] memory handlesList = new bytes32[](1);
        handlesList[0] = ebool.unwrap(d.ackPendingResult);
        FHE.checkSignatures(handlesList, abi.encode(matched), decryptionProof);

        d.ackPending = false;
        if (matched) {
            d.acknowledged = true;
            emit RecipientAcknowledged(user, index, users[user].messages[index].claimedBy);
        } else {
            emit AcknowledgementRejected(user, index, d.ackAttempts);
        }
    }

    /// @notice Grant the claimer of record decryption access to psi (SemiPassive mode, callable by anyone)
    /// @dev The core's claim() is size-bound, so psi is released here; access goes only to claimedBy.
    /// @param user The deceased sender's address
    /// @param index The message index
    function releaseReceiptSalt(address user, uint256 index) external {
        User storage u = users[user];
        if (!(index < u.messages.length)) revert InvalidIndex();
        Message storage m = u.messages[index];
        if (!m.claimed) revert MessageNotClaimed();
        Delivery storage d = deliveries[user][index];
        if (d.mode != DeliveryMode.SemiPassive) revert WrongDeliveryMode();
        FHE.allow(d.receiptSalt, m.claimedBy);
    }

    /// @notice EIP-712 digest of a SemiPassive receipt, as signed by the recipient
    /// @dev Domain: name "Farewell", version "1", chainId, verifyingContract = this (the core address).
    ///      Receipt(address owner,uint256 messageIndex,bytes32 commitment,address claimer).
    /// @param user The deceased sender's address
    /// @param index The message index
    /// @param claimer The claimer the receipt is issued to
    /// @return The digest to sign with eth_signTypedData_v4
    function receiptDigest(address user, uint256 index, address claimer) public view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("Farewell"),
                keccak256("1"),
                block.chainid,
                address(this)
            )
        );
        bytes32 structHash = keccak256(
            abi.encode(RECEIPT_TYPEHASH, user, index, deliveries[user][index].recipientCommitment, claimer)
        );
        return keccak256(abi.encodePacked("\x19\x01", domain, structHash));
    }

    /// @notice Prove delivery with a receipt signed by the recipient key the sender committed to (SemiPassive)
    /// @dev Checks theta = keccak256(abi.encode(uint256(psi), recipient)) and that `recipient` signed the
    ///      EIP-712 receipt for this message and for msg.sender (the claimer of record). The receipt binds the
    ///      chain, contract, sender, message index, commitment and claimer, so it cannot be replayed elsewhere.
    /// @param user The deceased sender's address
    /// @param index The message index
    /// @param recipient The recipient address committed in theta
    /// @param psi The salt of theta (decrypted by the claimer after releaseReceiptSalt)
    /// @param signature The recipient's 65-byte signature over receiptDigest(user, index, msg.sender)
    function proveSignedReceipt(
        address user,
        uint256 index,
        address recipient,
        uint128 psi,
        bytes calldata signature
    ) external {
        (, Delivery storage d) = _claimedByCaller(user, index, DeliveryMode.SemiPassive);
        if (d.receiptProven) revert AlreadyProven();
        if (keccak256(abi.encode(uint256(psi), recipient)) != d.recipientCommitment) revert InvalidReceipt();
        if (signature.length != 65) revert InvalidReceipt();
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        // Reject malleable high-s signatures (EIP-2)
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) revert InvalidReceipt();
        address signer = ecrecover(receiptDigest(user, index, msg.sender), v, r, s);
        if (signer == address(0) || signer != recipient) revert InvalidReceipt();
        d.receiptProven = true;
        emit ReceiptProven(user, index, msg.sender, recipient);
    }

    /// @notice Get the delivery mode and proof state of a message
    /// @param user The sender's address
    /// @param index The message index
    /// @return mode The delivery mode
    /// @return ackSet Whether a current (non-stale) acknowledgement secret is stored (Active)
    /// @return attempts Acknowledgement guesses in the current batch
    /// @return pending Whether a guess awaits resolution
    /// @return pendingHandle Handle of the publicly decryptable result of the pending guess
    /// @return delivered Whether delivery is proven by the mode's own path (acknowledgement or signed receipt)
    /// @return claimer The claimer of record (address(0) if unclaimed): the only address that may prove delivery
    /// @return cooldownEnd No new acknowledgement batch before this time (0 if none)
    /// @return pendingSince When the pending guess was submitted
    function getDeliveryStatus(
        address user,
        uint256 index
    )
        external
        view
        returns (
            DeliveryMode mode,
            bool ackSet,
            uint8 attempts,
            bool pending,
            bytes32 pendingHandle,
            bool delivered,
            address claimer,
            uint64 cooldownEnd,
            uint64 pendingSince
        )
    {
        User storage u = users[user];
        if (!(index < u.messages.length)) revert InvalidIndex();
        Delivery storage d = deliveries[user][index];
        Message storage m = u.messages[index];
        return (
            d.mode,
            FHE.isInitialized(d.ackSecret) && d.ackMessageHash == m.hash,
            d.ackAttempts,
            d.ackPending,
            ebool.unwrap(d.ackPendingResult),
            d.acknowledged || d.receiptProven,
            m.claimedBy,
            d.ackCooldownEnd,
            d.ackPendingSince
        );
    }

    /// @notice SemiPassive commitment and encrypted salt of a message
    /// @param user The sender's address
    /// @param index The message index
    /// @return commitment theta = keccak256(abi.encode(uint256(psi), recipient))
    /// @return salt Handle of the FHE-encrypted psi (decryptable by the sender, and by the claimer after release)
    function getReceiptCommitment(address user, uint256 index) external view returns (bytes32 commitment, euint128 salt) {
        Delivery storage d = deliveries[user][index];
        return (d.recipientCommitment, d.receiptSalt);
    }

    // --- Open re-delivery ---

    /// @notice Whether delivery of a message is proven through the path of its delivery mode
    /// @dev Passive: every recipient proven via zk.email (a message without recipient hashes is never proven).
    ///      Active: a verified recipient acknowledgement. SemiPassive: a verified signed receipt.
    ///      Each of these refuses resetClaim, and none can be undone, so a proven message stays proven.
    function _deliveryProven(Message storage m, Delivery storage d) internal view returns (bool) {
        if (d.mode == DeliveryMode.Active) return d.acknowledged;
        if (d.mode == DeliveryMode.SemiPassive) return d.receiptProven;
        uint256 n = m.recipientEmailHashes.length;
        return n > 0 && m.provenRecipientsBitmap == (uint256(1) << n) - 1;
    }

    /// @notice Grant FHE decryption access on an encrypted string (limbs and byte length)
    function _allowEncryptedString(EncryptedString storage str, address allowee) internal {
        for (uint256 i = 0; i < str.limbs.length; ) {
            FHE.allow(str.limbs[i], allowee);
            unchecked { ++i; }
        }
        if (FHE.isInitialized(str.byteLen)) FHE.allow(str.byteLen, allowee);
    }

    /// @notice Obtain the released data of a delivered message to deliver it again, without any reward
    /// @dev Open re-delivery. Once delivery of a message is proven (the proof that blocks resetClaim), any
    ///      address may obtain what claim() releases: the key share s, the recipient contact, the passphrase
    ///      hint and the sender's display name (the ciphertext is public). A claimer who proved delivery
    ///      without delivering therefore cannot bury the message. claimedBy, the reward and the delivery
    ///      state are unchanged: the reward stays with the claimer of record. Requires the sender deceased
    ///      (as claim does) and the message not revoked. Idempotent per caller: a repeated call is a no-op.
    ///      SECURITY: FHE.allow() grants are permanent. The caller learns s but not s', as any claimer.
    /// @param user The deceased sender's address
    /// @param index The message index
    function claimForRedelivery(address user, uint256 index) external {
        User storage u = users[user];
        if (!u.deceased) revert NotDeliverable();
        if (!(index < u.messages.length)) revert InvalidIndex();
        Message storage m = u.messages[index];
        if (m.revoked) revert MessageWasRevoked();
        if (!_deliveryProven(m, deliveries[user][index])) revert DeliveryNotProven();
        if (redeliverers[user][index][msg.sender]) return;
        redeliverers[user][index][msg.sender] = true;

        FHE.allow(m._skShare, msg.sender);
        _allowEncryptedString(m.recipientEmail, msg.sender);
        _allowEncryptedString(m.passphraseHint, msg.sender);
        _allowEncryptedString(u.encryptedName, msg.sender);

        emit RedeliveryGranted(user, index, msg.sender);
    }

    /// @notice Whether a message is open for re-delivery and whether `account` already obtained its data
    /// @param user The sender's address
    /// @param index The message index
    /// @param account The address to check
    /// @return open The sender is deceased, the message is not revoked and its delivery is proven
    /// @return granted `account` called claimForRedelivery for this message
    function getRedeliveryStatus(
        address user,
        uint256 index,
        address account
    ) external view returns (bool open, bool granted) {
        User storage u = users[user];
        if (!(index < u.messages.length)) revert InvalidIndex();
        Message storage m = u.messages[index];
        open = u.deceased && !m.revoked && _deliveryProven(m, deliveries[user][index]);
        granted = redeliverers[user][index][account];
    }

    /// @notice Message data for a re-deliverer: same values as the core's retrieve()
    /// @dev The core's retrieve() serves only the sender and the claimer of record; this view serves the
    ///      callers of claimForRedelivery. The handles decrypt only for addresses the ACL allows.
    /// @param owner The deceased sender's address
    /// @param index The message index
    function retrieveForRedelivery(
        address owner,
        uint256 index
    )
        external
        view
        returns (
            euint128 skShare,
            euint256[] memory encodedRecipientEmail,
            euint32 emailByteLen,
            bytes memory payload,
            string memory publicMessage,
            bytes32 hash,
            string memory cryptoScheme,
            euint256[] memory hintLimbs,
            euint32 hintByteLen,
            euint256[] memory nameLimbs,
            euint32 nameByteLen
        )
    {
        User storage u = users[owner];
        if (!(index < u.messages.length)) revert InvalidIndex();
        if (!redeliverers[owner][index][msg.sender]) revert NotClaimant();
        Message storage m = u.messages[index];
        return (
            m._skShare,
            m.recipientEmail.limbs,
            m.recipientEmail.byteLen,
            m.payload,
            m.publicMessage,
            m.hash,
            m.cryptoScheme,
            m.passphraseHint.limbs,
            m.passphraseHint.byteLen,
            u.encryptedName.limbs,
            u.encryptedName.byteLen
        );
    }

    // --- Admin Functions ---

    /// @notice Set the zk-email Groth16 verifier contract address
    /// @param _verifier The verifier contract address
    function setZkEmailVerifier(address _verifier) external onlyOwner {
        if (_verifier == address(0)) revert ZeroAddress();
        zkEmailVerifier = _verifier;
        emit ZkEmailVerifierSet(_verifier);
    }

    /// @notice Set a DKIM public key hash as trusted or untrusted
    /// @param domain The domain hash (use bytes32(0) for global)
    /// @param pubkeyHash The DKIM public key hash
    /// @param trusted Whether this key should be trusted
    function setTrustedDkimKey(bytes32 domain, uint256 pubkeyHash, bool trusted) external onlyOwner {
        trustedDkimKeys[domain][pubkeyHash] = trusted;
        emit DkimKeyUpdated(domain, pubkeyHash, trusted);
    }

    /// @notice Whitelist or delist a reward token
    /// @param token The token address (ERC-20 or confidential ERC-20)
    /// @param allowed Whether the token is allowed as a reward
    function setAllowedRewardToken(address token, bool allowed) external onlyOwner {
        allowedRewardTokens[token] = allowed;
        emit RewardTokenWhitelisted(token, allowed);
    }

    /// @notice Get message reward information
    /// @param user The user's address
    /// @param messageIndex The message index
    /// @return reward The per-message reward amount (0 for confidential)
    /// @return numRecipients The number of recipients for proof verification
    /// @return provenRecipientsBitmap Bitmap of which recipients have been proven
    /// @return deliveryCommitment Poseidon commitment to the delivery package
    /// @return rewardToken The reward token address (address(0) for ETH)
    /// @return rewardType The type of reward
    function getMessageRewardInfo(
        address user,
        uint256 messageIndex
    )
        external
        view
        returns (
            uint256 reward,
            uint256 numRecipients,
            uint256 provenRecipientsBitmap,
            bytes32 deliveryCommitment,
            address rewardToken,
            RewardType rewardType
        )
    {
        User storage u = users[user];
        if (!(messageIndex < u.messages.length)) revert InvalidIndex();

        Message storage m = u.messages[messageIndex];
        return (m.reward, m.recipientEmailHashes.length, m.provenRecipientsBitmap, m.deliveryCommitment, m.rewardToken, m.rewardType);
    }

    /// @notice Get recipient email hash at a specific index
    /// @param user The user's address
    /// @param messageIndex The message index
    /// @param recipientIndex The recipient index
    /// @return The Poseidon hash of the recipient email
    function getRecipientEmailHash(
        address user,
        uint256 messageIndex,
        uint256 recipientIndex
    ) external view returns (bytes32) {
        User storage u = users[user];
        if (!(messageIndex < u.messages.length)) revert InvalidIndex();

        Message storage m = u.messages[messageIndex];
        if (!(recipientIndex < m.recipientEmailHashes.length)) revert InvalidIndex();

        return m.recipientEmailHashes[recipientIndex];
    }

    // --- Discoverability ---
    // Implements the opt-in discoverable users list described in docs/discoverability.md.
    // Deceased users intentionally remain in the list so claimers can find and process them.

    /// @notice Toggle discoverability for the calling user
    /// @param _discoverable Whether the user should be discoverable
    function setDiscoverable(bool _discoverable) external onlyRegistered(msg.sender) {
        if (_discoverable) {
            if (discoverableIndex[msg.sender] != 0) revert AlreadyDiscoverable();
            discoverableUsers.push(msg.sender);
            discoverableIndex[msg.sender] = discoverableUsers.length; // 1-indexed
            emit DiscoverabilityChanged(msg.sender, true);
        } else {
            uint256 idx = discoverableIndex[msg.sender];
            if (idx == 0) revert NotDiscoverable();
            // Swap-and-pop removal
            uint256 lastIdx = discoverableUsers.length - 1;
            if (idx - 1 != lastIdx) {
                address lastUser = discoverableUsers[lastIdx];
                discoverableUsers[idx - 1] = lastUser;
                discoverableIndex[lastUser] = idx;
            }
            discoverableUsers.pop();
            discoverableIndex[msg.sender] = 0;
            emit DiscoverabilityChanged(msg.sender, false);
        }
    }

    /// @notice Get paginated list of discoverable users
    /// @param offset Starting index in the discoverable users array
    /// @param limit Maximum number of addresses to return
    /// @return result Array of discoverable user addresses
    function getDiscoverableUsers(uint256 offset, uint256 limit) external view returns (address[] memory result) {
        uint256 total = discoverableUsers.length;
        if (!(offset < total)) {
            return new address[](0);
        }
        uint256 end = offset + limit;
        if (end > total) {
            end = total;
        }
        uint256 count = end - offset;
        result = new address[](count);
        for (uint256 i = 0; i < count; ) {
            result[i] = discoverableUsers[offset + i];
            unchecked {
                ++i;
            }
        }
    }

    /// @notice Get total number of discoverable users
    /// @return Total count of users who opted into discoverability
    function getDiscoverableCount() external view returns (uint256) {
        return discoverableUsers.length;
    }
}
