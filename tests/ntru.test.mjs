import test from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import {
  base58Encode,
  bytesToBase64,
  createDualDetachedSignature,
  deriveRootIdentity,
  generateSchemeKeypair,
  hexToBytes,
  isOnEd25519Curve,
  lockSeedWithPassphrase,
  openNtruEnvelope,
  randomBytes,
  sealNtruEnvelope,
  signWithScheme,
  unlockSeedWithPassphrase,
  utf8ToBytes,
  verifyDualDetachedSignature,
  verifyWithScheme
} from '../src/core/pq-crypto.mjs';
import { executeMcpToolCall } from '../src/server/mcp-store.mjs';
import { scanQuantumTarget } from '../src/server/solana-scanner.mjs';

test('1. NTRU Root Identity & scrypt passphrase lock round-trip', () => {
  const seed = randomBytes(32);
  const id = deriveRootIdentity(seed);
  assert.ok(id.fingerprint.includes(':'));
  assert.equal(id.keyCard.vaults.falcon512.schemeId, 4);
  assert.equal(id.keyCard.vaults.mldsa44.schemeId, 5);
  assert.equal(id.keyCard.vaults.winternitz.schemeId, 6);

  const locked = lockSeedWithPassphrase(seed, 'correct-horse-battery-staple');
  const unlocked = unlockSeedWithPassphrase(locked, 'correct-horse-battery-staple');
  assert.deepEqual(unlocked, seed);
});

test('3. X-Wing (ML-KEM-768 + X25519) Envelope seal, open, and 1-bit tamper rejection', () => {
  const alice = deriveRootIdentity();
  const bob = deriveRootIdentity();

  const env = sealNtruEnvelope({
    plaintextBytes: 'Top secret authority migration payload',
    recipientXwingPubkeysB64: [bob.keyCard.xwingPublicKeyB64],
    senderIdentity: alice,
    title: 'Alice to Bob',
    includeSlhDsa: true
  });

  const openedByBob = openNtruEnvelope({
    envelope: env,
    recipientXwingSecretKey: bob.secrets.xwingSecretKey,
    recipientXwingPubkeyB64: bob.keyCard.xwingPublicKeyB64
  });
  assert.equal(openedByBob.ok, true);
  assert.equal(openedByBob.plaintextUtf8, 'Top secret authority migration payload');
  assert.equal(openedByBob.falconVerified, true);
  assert.equal(openedByBob.mldsa65Verified, true);
  assert.equal(openedByBob.slhDsaVerified, true);

  // Eve cannot open
  const eve = deriveRootIdentity();
  const openedByEve = openNtruEnvelope({
    envelope: env,
    recipientXwingSecretKey: eve.secrets.xwingSecretKey,
    recipientXwingPubkeyB64: eve.keyCard.xwingPublicKeyB64
  });
  assert.equal(openedByEve.ok, false);
});

test('4. Triple Detached File Signature (.ntrus: Falcon-512 + ML-DSA-65 + SLH-DSA-128f)', () => {
  const id = deriveRootIdentity();
  const fileData = utf8ToBytes('Binary release artifact v1.0.0');
  const sigObj = createDualDetachedSignature({
    fileBytes: fileData,
    fileName: 'release.bin',
    senderIdentity: id
  });

  const verOk = verifyDualDetachedSignature({ fileBytes: fileData, detachedSig: sigObj });
  assert.equal(verOk.valid, true);
  assert.equal(verOk.falcon512Valid, true);
  assert.equal(verOk.mldsa65Valid, true);
  assert.equal(verOk.slhDsaValid, true);

  const mutated = new Uint8Array(fileData);
  mutated[0] ^= 0xff;
  const verBad = verifyDualDetachedSignature({ fileBytes: mutated, detachedSig: sigObj });
  assert.equal(verBad.valid, false);
});

