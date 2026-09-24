pragma circom 2.1.6;

include "circomlib/circuits/poseidon.circom";
include "@zk-email/circuits/email-verifier.circom";
include "@zk-email/circuits/helpers/reveal-substring.circom";
include "@zk-email/circuits/utils/bytes.circom";
include "@zk-email/circuits/utils/hash.circom";

// FarewellDelivery (v3)
// ======================
// Proves that a DKIM-signed email was sent to a specific recipient and that
// its signed body carries the message's delivery package: the on-chain key
// share s, the ciphertext digest keccak256(C), and the scheme identifiers,
// bound to the message identifier (sender address, message index).
//
// Delivery package line (fixed width, 174 ASCII bytes, lowercase hex):
//
//   Farewell-Package: v1:<sender>:<index>:<s>:<ctHash>:<enc>:<kdf>
//
//   sender  40 hex chars   message owner's Ethereum address (no 0x)
//   index    8 hex chars   message index in the owner's message array (uint32)
//   s       32 hex chars   on-chain key share s (128-bit, big-endian)
//   ctHash  64 hex chars   keccak256 of the stored ciphertext C (m.payload)
//   enc      2 hex chars   payload cipher id  (01 = AES-128-GCM)
//   kdf      2 hex chars   recipient-share id (00 = random s', 01 = SHAKE128
//                          passphrase derivation)
//
// Delivery commitment (stored on-chain by the sender at message creation):
//
//   deliveryCommitment = PoseidonModular(PackBytes(packageLine))
//
// PackBytes packs the 174 bytes little-endian into ceil(174/31) = 6 field
// elements, so PoseidonModular(6) is a single Poseidon(6) call. The sender
// computes the same value client-side. Because s is a uniform 128-bit secret,
// the commitment reveals nothing about the plaintext, and a valid proof for
// this commitment implies that the DKIM-signed body contains s.
//
// Public signals (what the Farewell contract reads as publicSignals):
//   [0] recipientHash = PoseidonModular(PackBytes(recipientEmail), senderAddress)
//       - recipientEmail is the full value of the DKIM-signed To: header
//         (canonical line "to:<recipientEmail>"); see step 2 below.
//       - salted with the sender's Ethereum address so an attacker who
//         guesses the email cannot confirm their guess without knowing
//         which sender to target.
//       - must match m.recipientEmailHashes[recipientIndex] on-chain.
//   [1] dkimKeyHash   = EmailVerifier.pubkeyHash
//       - Poseidon(k/2)(pubkey chunks) as produced natively by zk-email.
//       - must be in trustedDkimKeys[bytes32(0)][...] on-chain (seeded by
//         scripts/fetch-dkim-keys.ts + scripts/wire-zkemail.ts).
//   [2] deliveryCommitment = PoseidonModular(PackBytes(packageLine)), where
//       packageLine is the 174-byte segment extracted from the DKIM-signed
//       (soft-line-break-decoded) body.
//       - must match m.deliveryCommitment on-chain.
//   [3] senderAddress  = Ethereum address of the farewell message sender
//       - public input (declared via main component's {public [...]}).
//
// Parameters:
//   maxHeadersLength    - header bytes (must be multiple of 64 for SHA
//                         block alignment). 1024 fits all mainstream
//                         provider headers for our simple emails.
//   maxBodyLength       - body bytes (after DKIM precomputed SHA prefix).
//                         The claimer places the package line at the end of
//                         the text body and precomputes the SHA-256 state of
//                         everything before it (ciphertext C, prose), so only
//                         the short tail enters the circuit.
//   maxRecipientBytes   - 256 matches @zk-email's EMAIL_ADDR_MAX_BYTES.
//   n, k                - RSA chunking: 121-bit chunks x 17 chunks =
//                         2057 bits capacity, enough for 2048-bit RSA
//                         (Gmail, Outlook, Yahoo, iCloud all use 2048).
//   markerLen           - byte length of the "Farewell-Package: v1:" prefix
//                         (21 bytes).
//   packageLen          - total byte length of the package line (174).
template FarewellDelivery(maxHeadersLength, maxBodyLength, maxRecipientBytes, n, k, markerLen, packageLen) {
    // ---- EmailVerifier inputs (mirror of @zk-email/circuits) ----
    signal input emailHeader[maxHeadersLength];
    signal input emailHeaderLength;
    signal input pubkey[k];
    signal input signature[k];
    signal input emailBody[maxBodyLength];
    signal input emailBodyLength;
    signal input bodyHashIndex;
    signal input precomputedSHA[32];
    // Decoded body with quoted-printable soft line breaks removed. EmailVerifier
    // (removeSoftLineBreaks=1) verifies the DKIM body hash over the raw emailBody,
    // then constrains this as the correct soft-line-break-removed decode. We
    // extract the package line from this so it survives provider QP wrapping.
    signal input decodedEmailBodyIn[maxBodyLength];

    // ---- Farewell-specific private inputs ----
    signal input recipientEmailStart;
    signal input recipientEmailLength;
    // Byte offset in the DECODED body where "Farewell-Package: v1:" begins.
    signal input packageStart;

    // Ethereum address of the farewell message sender (salt for recipient hash)
    signal input senderAddress;

    // ---- Public outputs ----
    signal output recipientHash;
    signal output dkimKeyHash;
    signal output deliveryCommitment;

    // 1. DKIM signature verification (RSA-SHA256 over canonicalized header,
    //    body hash check against bh= in header).
    component ev = EmailVerifier(
        maxHeadersLength,
        maxBodyLength,
        n,
        k,
        /* ignoreBodyHashCheck */ 0,
        /* enableHeaderMasking */ 0,
        /* enableBodyMasking   */ 0,
        /* removeSoftLineBreaks*/ 1
    );
    ev.emailHeader      <== emailHeader;
    ev.emailHeaderLength <== emailHeaderLength;
    ev.pubkey           <== pubkey;
    ev.signature        <== signature;
    ev.emailBody        <== emailBody;
    ev.emailBodyLength  <== emailBodyLength;
    ev.bodyHashIndex    <== bodyHashIndex;
    ev.precomputedSHA   <== precomputedSHA;
    ev.decodedEmailBodyIn <== decodedEmailBodyIn;

    dkimKeyHash <== ev.pubkeyHash;

    // 2. Extract the recipient bytes from the signed header and pin them to
    //    the value of the To: header field.
    //
    //    DKIM relaxed header canonicalization (RFC 6376, Sec. 3.4.2) lowercases
    //    field names, unfolds continuation lines, and removes whitespace
    //    around the colon, so the signed header block is a sequence of lines
    //    "name:value" separated by CRLF, and a CRLF inside a canonical header
    //    block always terminates a field. We therefore require:
    //      (a) the three bytes before the revealed range are "to:";
    //      (b) those are preceded by CRLF, or "to:" is at header offset 0
    //          (recipientEmailStart == 3);
    //      (c) the revealed range is followed by CRLF.
    //    (a) and (b) place the start of the range at the beginning of the value
    //    of a field whose name is exactly "to"; (c) makes the range end at the
    //    end of a line. The range cannot contain CR or LF: its bytes are hashed
    //    into recipientHash below, and the contract compares that hash with the
    //    sender's commitment to a plain email address, which contains neither.
    //    Hence the range is exactly one full To: field value, and a valid proof
    //    requires the signed To: header to be "to:<recipient>". Placing the
    //    address in Subject: or any other signed header no longer verifies.
    //    The trailing CRLF cannot come from SHA-256 padding: the last signed
    //    header is DKIM-Signature (value ending in "b="), and the padding starts
    //    with 0x80. Bytes past emailHeaderLength are zero (EmailVerifier
    //    enforces this), so the checks also stay inside the signed header.
    //    Uniqueness is no longer needed for soundness and is disabled, so an
    //    address that also appears in another header (e.g. Reply-To:) does not
    //    break completeness.
    component recipientReveal = RevealSubstring(
        maxHeadersLength,
        maxRecipientBytes,
        /* shouldCheckUniqueness */ 0
    );
    recipientReveal.in                 <== emailHeader;
    recipientReveal.substringStartIndex <== recipientEmailStart;
    recipientReveal.substringLength    <== recipientEmailLength;

    // 2a. "to:" immediately before the value. ItemAtIndex constrains its index
    //     to lie in [0, maxHeadersLength), so recipientEmailStart >= 3.
    var toPrefix[3] = [116, 111, 58]; // 't' 'o' ':'
    component toAt[3];
    for (var i = 0; i < 3; i++) {
        toAt[i] = ItemAtIndex(maxHeadersLength);
        toAt[i].in    <== emailHeader;
        toAt[i].index <== recipientEmailStart - 3 + i;
        toAt[i].out === toPrefix[i];
    }

    // 2b. CRLF before "to:", unless the To: field is the first header line.
    //     When isFirstLine = 1 the index is shifted to a valid position and the
    //     check is disabled.
    signal isFirstLine <== IsEqual()([recipientEmailStart, 3]);
    var crlf[2] = [13, 10];
    component preAt[2];
    signal preDiff[2];
    for (var i = 0; i < 2; i++) {
        preAt[i] = ItemAtIndex(maxHeadersLength);
        preAt[i].in    <== emailHeader;
        preAt[i].index <== recipientEmailStart - 5 + i + 5 * isFirstLine;
        preDiff[i] <== preAt[i].out - crlf[i];
        (1 - isFirstLine) * preDiff[i] === 0;
    }

    // 2c. CRLF right after the value.
    component postAt[2];
    for (var i = 0; i < 2; i++) {
        postAt[i] = ItemAtIndex(maxHeadersLength);
        postAt[i].in    <== emailHeader;
        postAt[i].index <== recipientEmailStart + recipientEmailLength + i;
        postAt[i].out === crlf[i];
    }

    // 3. Pack the extracted bytes into BN254 field elements (31 bytes each)
    //    and Poseidon-hash via PoseidonModular, which chunks into groups of
    //    16 inputs internally and folds with Poseidon(2). This is the same
    //    commitment scheme the claimer and site compute in userland.
    component packer = PackBytes(maxRecipientBytes);
    for (var i = 0; i < maxRecipientBytes; i++) {
        packer.in[i] <== recipientReveal.substring[i];
    }
    var packedLen = computeIntChunkLength(maxRecipientBytes);
    component hasher = PoseidonModular(packedLen + 1);
    for (var i = 0; i < packedLen; i++) {
        hasher.in[i] <== packer.out[i];
    }
    hasher.in[packedLen] <== senderAddress;
    recipientHash <== hasher.out;

    // 4. Bind the delivery package to the DKIM-signed email body.

    // 4a. Extract the packageLen-byte package line from the decoded body at
    //     the claimed position. RevealSubstring constrains the range to lie
    //     inside the body and the output bytes to equal the body bytes there.
    component pkgReveal = RevealSubstring(
        maxBodyLength,
        packageLen,
        /* shouldCheckUniqueness */ 0
    );
    pkgReveal.in                  <== decodedEmailBodyIn;
    pkgReveal.substringStartIndex <== packageStart;
    pkgReveal.substringLength     <== packageLen;

    // 4b. The line must start with "Farewell-Package: v1:". The prefix is
    //     also covered by the hash below; this check keeps the extracted
    //     range anchored to a well-formed package line.
    //     ASCII: F a r e w e l l - P a c k a g e : SP v 1 :
    var marker[21] = [70, 97, 114, 101, 119, 101, 108, 108, 45, 80, 97, 99, 107, 97, 103, 101, 58, 32, 118, 49, 58];
    for (var i = 0; i < markerLen; i++) {
        pkgReveal.substring[i] === marker[i];
    }

    // 4c. deliveryCommitment = PoseidonModular(PackBytes(packageLine)).
    //     The contract compares this public signal with m.deliveryCommitment.
    component pkgPacker = PackBytes(packageLen);
    for (var i = 0; i < packageLen; i++) {
        pkgPacker.in[i] <== pkgReveal.substring[i];
    }
    var pkgPackedLen = computeIntChunkLength(packageLen);
    component pkgHasher = PoseidonModular(pkgPackedLen);
    for (var i = 0; i < pkgPackedLen; i++) {
        pkgHasher.in[i] <== pkgPacker.out[i];
    }
    deliveryCommitment <== pkgHasher.out;
}

// maxHeadersLength, maxBodyLength, maxRecipientBytes, n, k, markerLen, packageLen
component main {public [senderAddress]} = FarewellDelivery(1024, 1024, 256, 121, 17, 21, 174);
