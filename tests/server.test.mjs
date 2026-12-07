import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';

process.env.NTRU_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'ntru-test-'));

const { ed25519 } = await import('@noble/curves/ed25519.js');
const pq = await import('../src/core/pq-crypto.mjs');
const vector = await import('../src/core/vector.mjs');
const store = await import('../src/server/mcp-store.mjs');
const { buildNtruMemo } = await import('../src/server/ntrubook.mjs');

test('wallet sign-in, then key card publish needs a valid ML-DSA-65 proof; server holds no secrets', () => {
  const priv = pq.randomBytes(32);
  const address = pq.base58Encode(ed25519.getPublicKey(priv));
  const chal = store.issueChallenge(address);
  assert.throws(() => store.verifyChallenge(address, chal.message, pq.bytesToBase64(new Uint8Array(64))));
  const chal2 = store.issueChallenge(address);
  const sess = store.verifyChallenge(address, chal2.message, pq.bytesToBase64(ed25519.sign(pq.utf8ToBytes(chal2.message), priv)));
  assert.equal(sess.verified, true);
  assert.equal(Object.keys(store.store.sessions.get(sess.sessionToken)).sort().join(','), 'address,expiresAtMs');

  const id = pq.deriveRootIdentity();
  const keyCard = {
    version: 'ntru-keycard-v1',
    fingerprint: id.fingerprint,
    xwingPublicKeyB64: id.keyCard.xwingPublicKeyB64,
    falcon512PublicKeyB64: id.keyCard.falcon512PublicKeyB64,
    mldsa65PublicKeyB64: id.keyCard.mldsa65PublicKeyB64
  };
  const { message } = store.keycardBindingMessage(address, keyCard);
  const other = pq.deriveRootIdentity();
  const forged = pq.signWithScheme({ schemeCode: 'ml-dsa-65', secretKeyBytes: other.secrets.mldsa65SecretKey, messageBytes: pq.utf8ToBytes(message) });
  assert.throws(() => store.publishKeycard(address, keyCard, forged.signatureB64), /does not verify/);
  const good = pq.signWithScheme({ schemeCode: 'ml-dsa-65', secretKeyBytes: id.secrets.mldsa65SecretKey, messageBytes: pq.utf8ToBytes(message) });
  const entry = store.publishKeycard(address, keyCard, good.signatureB64);
  assert.equal(entry.keyCard.xwingPublicKeyB64, keyCard.xwingPublicKeyB64);
  assert.ok(!JSON.stringify(store.store).includes(pq.bytesToBase64(id.secrets.xwingSecretKey)));
});

test('withdraw Advance commits to destination and amount', () => {
  const kp = pq.generateSchemeKeypair('falcon-512');
  const keypair = { publicKey: kp.publicKeyBytes, secretKey: kp.secretKeyBytes };
  const nonce = pq.randomBytes(32);
  const feePayerB58 = pq.base58Encode(ed25519.getPublicKey(pq.randomBytes(32)));
  const to = pq.base58Encode(ed25519.getPublicKey(pq.randomBytes(32)));
  const signed = vector.signWithdraw({ schemeCode: 'falcon-512', keypair, nonce, toB58: to, lamports: 1_000_000, feePayerB58 });
  assert.equal(vector.verifyAdvance({ schemeCode: 'falcon-512', identity: kp.publicKeyBytes, nonce, instructions: signed.instructions, feePayerB58 }).ok, true);

  const tampered = vector.signWithdraw({ schemeCode: 'falcon-512', keypair, nonce, toB58: to, lamports: 2_000_000, feePayerB58 }).instructions;
  tampered[0] = signed.instructions[0];
  assert.equal(vector.verifyAdvance({ schemeCode: 'falcon-512', identity: kp.publicKeyBytes, nonce, instructions: tampered, feePayerB58 }).ok, false);
});

test('NtruBook memo format is strict', () => {
  const h = 'ab'.repeat(32);
  assert.equal(buildNtruMemo('notary', h, 'report.pdf'), `ntru:v1:notary:${h}:report.pdf`);
  assert.throws(() => buildNtruMemo('notary', 'xyz'));
  assert.throws(() => buildNtruMemo('mint', h));
});
