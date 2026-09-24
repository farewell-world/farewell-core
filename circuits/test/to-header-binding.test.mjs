// Circuit test: the recipient address must be the value of the DKIM-signed
// To: header (circuit v3, step 2). Run after circuits/build.sh:
//
//   node --test circuits/test/to-header-binding.test.mjs
//
// Emails are DKIM-signed (relaxed/relaxed, rsa-sha256) with a throwaway
// 2048-bit key generated in the test, and fed to the EmailVerifier input
// generator directly (no DNS). Witness generation fails on any violated
// constraint, so a rejected case throws.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));
const BUILD = join(__dirname, "..", "build", "farewell_delivery_js");
const WASM = join(BUILD, "farewell_delivery.wasm");

const SENDER_ADDR = "0x1111111111111111111111111111111111111111";
const RECIPIENT = "alice@example.com";
const ATTACKER = "claimer@evil.test";
const PACKAGE_LINE =
  "Farewell-Package: v1:" +
  ["1111111111111111111111111111111111111111", "00000000", "0123456789abcdef0123456789abcdef",
   "ab".repeat(32), "01", "00"].join(":");

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicExponent: 65537 });
const modulus = BigInt("0x" + Buffer.from(publicKey.export({ format: "jwk" }).n, "base64url").toString("hex"));

// Relaxed canonical header block and body, signed as a provider would.
function signedEmail(headers /* [name, value][] */) {
  const body = `Your Farewell message follows.\r\n\r\n${PACKAGE_LINE}\r\n`;
  const bh = createHash("sha256").update(body).digest("base64");
  const names = headers.map(([n]) => n.toLowerCase()).join(":");
  const dkimValue = `v=1; a=rsa-sha256; c=relaxed/relaxed; d=sender.test; s=sel; h=${names}; bh=${bh}; b=`;
  const canon =
    headers.map(([n, v]) => `${n.toLowerCase()}:${v.trim()}\r\n`).join("") + `dkim-signature:${dkimValue}`;
  const sig = sign("sha256", Buffer.from(canon), privateKey);
  return {
    publicKey: modulus,
    signature: BigInt("0x" + sig.toString("hex")),
    headers: Buffer.from(canon),
    body: Buffer.from(body),
    bodyHash: bh,
    signingDomain: "sender.test",
    selector: "sel",
    algo: "rsa-sha256",
    format: "relaxed/relaxed",
    modulusLength: 2048,
  };
}

async function buildInput(dkim, recipientStart) {
  const { generateEmailVerifierInputsFromDKIMResult } = await import("@zk-email/helpers");
  const ev = generateEmailVerifierInputsFromDKIMResult(dkim, {
    maxHeadersLength: 1024,
    maxBodyLength: 1024,
    ignoreBodyHashCheck: false,
    shaPrecomputeSelector: "Farewell-Package: ",
    removeSoftLineBreaks: true,
  });
  const decoded = Buffer.from(ev.decodedEmailBodyIn.map(Number)).toString("latin1");
  return {
    ...ev,
    recipientEmailStart: String(recipientStart),
    recipientEmailLength: String(RECIPIENT.length),
    packageStart: String(decoded.indexOf("Farewell-Package: v1:")),
    senderAddress: BigInt(SENDER_ADDR).toString(),
  };
}

// A fresh calculator per call: the wasm instance keeps error state between runs.
async function witness(input) {
  const wc = require(join(BUILD, "witness_calculator.js"));
  const calculator = await wc(readFileSync(WASM));
  return calculator.calculateWitness(input, true);
}

async function expectedRecipientHash() {
  const { buildPoseidon } = await import("circomlibjs");
  const poseidon = await buildPoseidon();
  const bytes = Buffer.alloc(256);
  Buffer.from(RECIPIENT).copy(bytes);
  const chunks = [];
  for (let i = 0; i < Math.ceil(256 / 31); i++) {
    let acc = 0n;
    for (let j = 0; j < 31 && i * 31 + j < 256; j++) acc += BigInt(bytes[i * 31 + j]) << BigInt(8 * j);
    chunks.push(acc);
  }
  chunks.push(BigInt(SENDER_ADDR));
  return poseidon.F.toObject(poseidon(chunks));
}

const skip = !existsSync(WASM) && "circuits/build/farewell_delivery_js missing; run circuits/build.sh";

test("accepts the recipient as the To: value", { skip, timeout: 600_000 }, async () => {
  const dkim = signedEmail([["From", "claimer@sender.test"], ["To", RECIPIENT], ["Subject", "Farewell"]]);
  const start = dkim.headers.toString("latin1").indexOf(`\r\nto:${RECIPIENT}\r\n`) + 5;
  const w = await witness(await buildInput(dkim, start));
  assert.equal(w[1], await expectedRecipientHash()); // public signal [0]
});

test("accepts a To: field that is the first header line", { skip, timeout: 600_000 }, async () => {
  const dkim = signedEmail([["To", RECIPIENT], ["From", "claimer@sender.test"], ["Subject", "Farewell"]]);
  assert.ok(dkim.headers.toString("latin1").startsWith(`to:${RECIPIENT}\r\n`));
  await witness(await buildInput(dkim, 3));
});

test("rejects the recipient placed only in Subject:", { skip, timeout: 600_000 }, async () => {
  const dkim = signedEmail([["From", "claimer@sender.test"], ["To", ATTACKER], ["Subject", RECIPIENT]]);
  const hdr = dkim.headers.toString("latin1");
  assert.equal(hdr.indexOf(`to:${RECIPIENT}`), -1);
  const start = hdr.indexOf(RECIPIENT);
  await assert.rejects(witness(await buildInput(dkim, start)));
});

test("rejects the recipient as one of several To: addresses", { skip, timeout: 600_000 }, async () => {
  // Only a To: value that is exactly the committed address is accepted.
  const dkim = signedEmail([["From", "claimer@sender.test"], ["To", `${RECIPIENT}, ${ATTACKER}`], ["Subject", "x"]]);
  const start = dkim.headers.toString("latin1").indexOf(`to:${RECIPIENT}`) + 3;
  await assert.rejects(witness(await buildInput(dkim, start)));
});

test("rejects a header whose name only ends in 'to:' (reply-to:)", { skip, timeout: 600_000 }, async () => {
  const dkim = signedEmail([["From", "claimer@sender.test"], ["To", ATTACKER], ["Reply-To", RECIPIENT]]);
  const start = dkim.headers.toString("latin1").indexOf(`reply-to:${RECIPIENT}`) + 9;
  await assert.rejects(witness(await buildInput(dkim, start)));
});
