import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  ED25519,
  EIP191,
  FALCON512,
  MLDSA44,
  SECP256K1,
  WINTERNITZ,
  XMSS,
  PublicKey,
  advanceMessage,
  createMultiAdvanceInstruction,
  createPassthroughInstruction,
  createWithdrawSubinstruction,
  findSystemPda,
  findVectorPda,
  signedNonce,
  signerDigest,
  verifyAdvanceTransaction
} from '../src/vendor/vector-sdk.mjs';

const fixture = JSON.parse(
  readFileSync(new URL('../packages/vector-sdk/fixtures/vectors.json', import.meta.url), 'utf8')
);
const SCHEMES = [ED25519, EIP191, SECP256K1, FALCON512, MLDSA44, WINTERNITZ, XMSS];
const bytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const hex = (b) => Buffer.from(b).toString('hex');

test('NTRU Falcon-512 and ML-DSA-44 keys sign Advances the SDK verifies; PDAs agree', async () => {
  const { generateSchemeKeypair, deriveVectorVaultPda, randomBytes } = await import('../src/core/pq-crypto.mjs');
  const { signAdvance, verifyAdvance, vectorAccountFor } = await import('../src/core/vector.mjs');
  const feePayerB58 = 'So11111111111111111111111111111111111111112';
  for (const code of ['falcon-512', 'ml-dsa-44']) {
    const kp = generateSchemeKeypair(code);
    const acc = vectorAccountFor(code, kp.publicKeyBytes);
    assert.equal(deriveVectorVaultPda(code, kp.publicKeyBytes).vectorPda, acc.vectorPda);
    assert.equal(deriveVectorVaultPda(code, kp.publicKeyBytes).systemVaultPda, acc.systemPda);
    const nonce = randomBytes(32);
    const signed = signAdvance({
      schemeCode: code,
      keypair: { publicKey: kp.publicKeyBytes, secretKey: kp.secretKeyBytes },
      nonce,
      memoText: 'ntru:test',
      feePayerB58
    });
    const ok = verifyAdvance({ schemeCode: code, identity: kp.publicKeyBytes, nonce, instructions: signed.instructions, feePayerB58 });
    assert.equal(ok.ok, true, code);
    assert.equal(ok.signers[0].digestHex, signed.digestHex);
    const wrongNonce = verifyAdvance({ schemeCode: code, identity: kp.publicKeyBytes, nonce: randomBytes(32), instructions: signed.instructions, feePayerB58 });
    assert.equal(wrongNonce.ok, false);
  }
});

test('vendored Vector SDK reproduces the Rust program fixture byte-for-byte', () => {
  const validUntil = BigInt(fixture.validUntil);
  const feePayer = new PublicKey(fixture.feePayer);
  const nonceAccount = new PublicKey(fixture.nonceAccount);
  const nonceAccountNonce = bytes(fixture.nonceAccountNonce);
  const listed = fixture.signers.map((s, i) => ({
    scheme: SCHEMES[i],
    identity: bytes(s.identity),
    nonce: bytes(s.nonce),
    nextKey: bytes(s.nextKey),
    signature: bytes(s.signature),
    json: s
  }));
  const signers = listed.map((s) => ({
    scheme: s.scheme,
    identity: s.identity,
    nextKey: s.nextKey,
    ...(s.scheme.id === ED25519.id ? { nonceAccount } : {})
  }));
  const signedOver = (s) => (s.scheme.id === ED25519.id ? signedNonce(nonceAccountNonce, s.nonce) : s.nonce);
  const passthrough = createPassthroughInstruction(ED25519, listed[0].identity, [
    createWithdrawSubinstruction(ED25519, listed[0].identity, feePayer, 1_000n)
  ]);

  const message = advanceMessage(signers, [], [passthrough], feePayer, validUntil);
  assert.equal(hex(message), fixture.message);

  for (const s of listed) {
    const [vector, bump] = findVectorPda(s.scheme, s.identity);
    assert.equal(vector.toBase58(), s.json.vector);
    assert.equal(bump, s.json.bump);
    assert.equal(findSystemPda(vector)[0].toBase58(), s.json.systemPda);
    assert.equal(hex(signerDigest(message, signedOver(s), vector, { nextKey: s.nextKey })), s.json.digest);
  }

  const advance = createMultiAdvanceInstruction(
    listed.map((s, i) => ({ ...signers[i], signature: s.signature })),
    validUntil
  );
  const verified = verifyAdvanceTransaction({
    transaction: [advance, passthrough],
    vectors: listed.map((s) => ({ scheme: s.scheme, identity: s.identity, nonce: s.nonce })),
    nonceAccounts: [
      { address: nonceAccount, nonce: nonceAccountNonce, vector: findVectorPda(ED25519, listed[0].identity)[0] }
    ],
    feePayer,
    slot: validUntil
  });
  assert.equal(verified.ok, true);
  assert.deepEqual(
    verified.signers.map((s) => hex(s.digest)),
    listed.map((s) => s.json.digest)
  );
});
