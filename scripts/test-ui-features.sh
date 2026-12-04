#!/bin/bash
# test-ui-features.sh - Smoke-test the deployed Farewell core + extension with cast (Foundry)
#
# Covers the plaintext entry points a client uses (registration, liveness,
# periods, council invitation flow, discoverability, access control). Calls
# that take FHE inputs (names, messages, encrypted votes) need the relayer SDK
# or the hardhat FHEVM mock and are covered by `npx hardhat test`.
#
# Prerequisites:
#   - Foundry (cast, used offline for ABI encoding/decoding), jq, curl
#   - Local hardhat node running with the contracts deployed
#     (npx hardhat deploy --network localhost --tags Farewell)
#
# JSON-RPC goes through curl rather than `cast call/send`: recent cast versions
# send both `input` and `data` in call objects, which the Hardhat node rejects.
# Transactions use the node's unlocked accounts (eth_sendTransaction) and
# impersonated throwaway accounts, so no private keys are needed.
#
# Environment overrides:
#   CONTRACT_ADDRESS - Farewell core address (default: deployments/localhost/Farewell.json)
#   RPC_URL          - RPC endpoint (default: http://localhost:8545)

set -u

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

RPC_URL="${RPC_URL:-http://localhost:8545}"
if [ -z "${CONTRACT_ADDRESS:-}" ]; then
    DEPLOYMENT_FILE="deployments/localhost/Farewell.json"
    if [ -f "$DEPLOYMENT_FILE" ]; then
        CONTRACT_ADDRESS=$(jq -r '.address' "$DEPLOYMENT_FILE")
    else
        echo -e "${RED}Error: no CONTRACT_ADDRESS and no $DEPLOYMENT_FILE${NC}"
        exit 1
    fi
fi

rpc() { curl -s -H 'content-type: application/json' "$RPC_URL" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"; }

# Node accounts 5, 6 and 7 (unlocked on `hardhat node`; the e2e suites use 0-4)
ACCOUNTS=$(rpc eth_accounts '[]' | jq -r '.result[]')
A=$(echo "$ACCOUNTS" | sed -n 6p)
B=$(echo "$ACCOUNTS" | sed -n 7p)
C=$(echo "$ACCOUNTS" | sed -n 8p)
if [ -z "$C" ]; then
    echo -e "${RED}Error: the node at $RPC_URL exposes fewer than 8 unlocked accounts${NC}"
    exit 1
fi
echo -e "${BLUE}=====================================${NC}"
echo -e "${BLUE}   Farewell Feature Smoke Tests${NC}"
echo -e "${BLUE}=====================================${NC}"
echo -e "Contract: ${YELLOW}$CONTRACT_ADDRESS${NC}  RPC: ${YELLOW}$RPC_URL${NC}"
echo -e "Accounts: A=$A B=$B C=$C"
echo ""

PASSED=0
FAILED=0
pass() { echo -e "  $1... ${GREEN}PASS${NC}"; PASSED=$((PASSED + 1)); }
fail() { echo -e "  $1... ${RED}FAIL${NC} ${2:-}"; FAILED=$((FAILED + 1)); }

# call "<fn(inputs)(outputs)>" args... -> decoded output (cast abi-decode format)
call() {
    local sig="$1"; shift
    local data res
    data=$(cast calldata "${sig%%)(*})" "$@") || return 1
    res=$(rpc eth_call "[{\"to\":\"$CONTRACT_ADDRESS\",\"data\":\"$data\"},\"latest\"]" | jq -r '.result // empty')
    [ -n "$res" ] && cast abi-decode "$sig" "$res"
}
# send <from> "<fn(inputs)>" args... -> exit status 0 iff the transaction succeeded
send() {
    local from="$1" sig="$2"; shift 2
    local data out hash status
    data=$(cast calldata "$sig" "$@") || return 1
    out=$(rpc eth_sendTransaction "[{\"from\":\"$from\",\"to\":\"$CONTRACT_ADDRESS\",\"data\":\"$data\",\"gas\":\"0xf42400\"}]")
    hash=$(echo "$out" | jq -r '.result // empty')
    [ -n "$hash" ] || return 1
    status=$(rpc eth_getTransactionReceipt "[\"$hash\"]" | jq -r '.result.status // empty')
    [ "$status" = "0x1" ]
}
has() { grep -ci "$1" >/dev/null && echo yes || echo no; }

expect_ok() { local name="$1"; shift; if send "$@"; then pass "$name"; else fail "$name" "(reverted)"; fi; }
expect_revert() { local name="$1"; shift; if send "$@"; then fail "$name" "(did not revert)"; else pass "$name"; fi; }
expect_eq() { if [ "$2" = "$3" ]; then pass "$1"; else fail "$1" "(got '$2', want '$3')"; fi; }

# A fresh funded account, impersonated on the node (a revert must come from
# the contract, not from a missing balance or signature)
fresh_account() {
    local addr
    addr=$(cast wallet new --json | jq -r '.[0].address')
    rpc hardhat_impersonateAccount "[\"$addr\"]" >/dev/null
    rpc hardhat_setBalance "[\"$addr\",\"0xde0b6b3a7640000\"]" >/dev/null
    echo "$addr"
}

DAY=86400

echo -e "${BLUE}[1/6] Registration${NC}"
for addr in "$A" "$B" "$C"; do
    if [ "$(call 'isRegistered(address)(bool)' "$addr")" != "true" ]; then
        send "$addr" "register(uint64,uint64,bool)" $((30 * DAY)) $((7 * DAY)) false
    fi
done
expect_eq "A is registered" "$(call 'isRegistered(address)(bool)' "$A")" "true"
REG_ON=$(call "getRegisteredOn(address)(uint64)" "$A" | awk '{print $1}')
USERS=$(call "getNumberOfRegisteredUsers()(uint64)" | awk '{print $1}')
expect_ok "Re-registering updates the periods" "$A" "register(uint64,uint64,bool)" $((30 * DAY)) $((7 * DAY)) false
expect_eq "Re-registering keeps registeredOn" "$(call 'getRegisteredOn(address)(uint64)' "$A" | awk '{print $1}')" "$REG_ON"
expect_eq "Re-registering does not count a new user" "$(call 'getNumberOfRegisteredUsers()(uint64)' | awk '{print $1}')" "$USERS"
expect_revert "Check-in period under 1 day reverts" "$(fresh_account)" "register(uint64,uint64)" 3600 $DAY
NEW=$(fresh_account)
USERS_BEFORE=$(call "getNumberOfRegisteredUsers()(uint64)" | awk '{print $1}')
expect_ok "Register with explicit periods" "$NEW" "register(uint64,uint64)" $DAY $DAY
expect_eq "Registered-user counter increments" "$(call 'getNumberOfRegisteredUsers()(uint64)' | awk '{print $1}')" "$((USERS_BEFORE + 1))"

echo -e "${BLUE}[2/6] Liveness and periods${NC}"
expect_ok "Ping" "$A" "ping()"
LAST=$(call "getLastCheckIn(address)(uint64)" "$A" | awk '{print $1}')
if [ -n "$LAST" ] && [ "$LAST" != "0" ]; then pass "Last check-in recorded ($LAST)"; else fail "Last check-in recorded"; fi
expect_eq "User state is Alive" "$(call 'getUserState(address)(uint8,uint64)' "$A" | head -1)" "0"
expect_eq "Not deceased" "$(call 'getDeceasedStatus(address)(bool)' "$A")" "false"
expect_ok "Set check-in period to 10 days" "$A" "setCheckInPeriod(uint64)" $((10 * DAY))
expect_revert "Grace period under 1 day reverts" "$A" "setGracePeriod(uint64)" 60
expect_revert "markDeceased on an alive user reverts" "$B" "markDeceased(address)" "$A"
expect_eq "Message count of a new user is 0" "$(call 'messageCount(address)(uint256)' "$NEW")" "0"

echo -e "${BLUE}[3/6] Council invitation flow${NC}"
if [ "$(call 'getCouncilMembers(address)(address[],uint64[])' "$A" | head -1 | has "$B")" = "yes" ]; then
    send "$A" "removeCouncilMember(address)" "$B"
fi
if [ "$(call 'getAcceptingInvitations(address)(bool)' "$B")" = "true" ]; then
    send "$B" "setAcceptingInvitations(bool)" false
fi
expect_revert "Invite to a user not accepting invitations reverts" "$A" "addCouncilMember(address)" "$B"
expect_ok "Invitee opts in" "$B" "setAcceptingInvitations(bool)" true
expect_revert "Owner cannot add self" "$A" "addCouncilMember(address)" "$A"
expect_ok "Owner invites B" "$A" "addCouncilMember(address)" "$B"
expect_eq "Invitation pending for B" "$(call 'getPendingInvitationsFor(address)(address[])' "$B" | has "$A")" "yes"
expect_revert "Third party cannot accept B's invitation" "$C" "acceptCouncilInvitation(address)" "$A"
expect_ok "B accepts" "$B" "acceptCouncilInvitation(address)" "$A"
expect_eq "B is in A's council" "$(call 'getCouncilMembers(address)(address[],uint64[])' "$A" | head -1 | has "$B")" "yes"
expect_eq "A listed for council member B" "$(call 'getUsersForCouncilMember(address)(address[])' "$B" | has "$A")" "yes"
expect_revert "Voting outside grace reverts" "$B" "voteOnStatus(address,bool)" "$A" true
expect_ok "Owner removes B" "$A" "removeCouncilMember(address)" "$B"
expect_eq "B no longer in A's council" "$(call 'getCouncilMembers(address)(address[],uint64[])' "$A" | head -1 | has "$B")" "no"

echo -e "${BLUE}[4/6] Discoverability${NC}"
if [ "$(call 'getDiscoverableUsers(uint256,uint256)(address[])' 0 1000 | has "$C")" = "yes" ]; then
    send "$C" "setDiscoverable(bool)" false
fi
expect_ok "Opt in to discovery" "$C" "setDiscoverable(bool)" true
expect_eq "Listed as discoverable" "$(call 'getDiscoverableUsers(uint256,uint256)(address[])' 0 1000 | has "$C")" "yes"
expect_revert "Opting in twice reverts" "$C" "setDiscoverable(bool)" true
expect_ok "Opt out" "$C" "setDiscoverable(bool)" false

echo -e "${BLUE}[5/6] Extension wiring${NC}"
EXT=$(call "extension()(address)")
if [ -n "$EXT" ] && [ "$EXT" != "0x0000000000000000000000000000000000000000" ]; then pass "Core points at an extension ($EXT)"; else fail "Core points at an extension"; fi

echo -e "${BLUE}[6/6] Access control${NC}"
expect_revert "Unregistered ping reverts" "$(fresh_account)" "ping()"
expect_revert "Non-owner cannot whitelist a reward token" "$A" "setAllowedRewardToken(address,bool)" "$C" true
expect_revert "Non-owner cannot set the zk-email verifier" "$A" "setZkEmailVerifier(address)" "$C"

echo ""
echo -e "  ${GREEN}Passed: $PASSED${NC}  ${RED}Failed: $FAILED${NC}"
if [ "$FAILED" -eq 0 ]; then
    echo -e "${GREEN}All tests passed!${NC}"
    exit 0
fi
echo -e "${RED}Some tests failed.${NC}"
exit 1
