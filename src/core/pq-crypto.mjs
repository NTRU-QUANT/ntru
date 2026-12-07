/**
 * NTRU ($NTRU) — Post-Quantum Cryptography & Solana Vector Core SDK
 *
 * Implements:
 * 1. NTRU Lattice / Falcon-512 (NIST FIPS 206 draft) — 897B pubkey, 666B padded wire sig
 * 2. ML-DSA-44 & ML-DSA-65 (NIST FIPS 204) — lattice digital signatures
 * 3. SLH-DSA-SHA2-128f (NIST FIPS 205) — stateless hash-based signatures (17,088B)
 * 4. Winternitz WOTS (DKKW25 target-sum over Keccak-256) — 41B pubkey, 849B sig
 * 5. XMSS-256 (Height-8 Merkle tree of DKKW25 leaves) — 41B pubkey, 1,037B sig, 256 leaves
 * 6. X-Wing Hybrid KEM (ML-KEM-768 + X25519) + AES-256-GCM + Dual PQ Signatures (.ntru envelopes)
 * 7. Solana Vector Smart Account PDA derivation, sysvar digest construction, and offline verification
 *    matching `vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV`.
 */

import { falcon512 } from '@noble/post-quantum/falcon.js';
import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { sha3_256 } from '@noble/hashes/sha3.js';
export { sha256, sha3_256 };
import { hkdf } from '@noble/hashes/hkdf.js';
import { scrypt } from '@noble/hashes/scrypt.js';
import { gcm } from '@noble/ciphers/aes.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import * as winternitz from '@blueshift-gg/solana-winternitz';
import * as winternitzHazmat from '@blueshift-gg/solana-winternitz/hazmat';
import * as xmss from '@blueshift-gg/solana-xmss';
import * as xmssHazmat from '@blueshift-gg/solana-xmss/hazmat';
import bs58 from 'bs58';

// ── Byte & Encoding Helpers ──────────────────────────────────────────

export function randomBytes(len) {
  const buf = new Uint8Array(len);
  globalThis.crypto.getRandomValues(buf);
  return buf;
}

export function fillRandom(buf) {
  globalThis.crypto.getRandomValues(buf);
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex) {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error('Invalid hex string length');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const clean = b64.replace(/-/g, '+').replace(/_/g, '/');
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(clean, 'base64'));
  }
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base58Encode(bytes) {
  return bs58.encode(bytes);
}

export function base58Decode(str) {
  return bs58.decode(str);
}

export function utf8ToBytes(str) {
  return new TextEncoder().encode(str);
}

export function bytesToUtf8(bytes) {
  return new TextDecoder().decode(bytes);
}

export function fingerprintSha3(bytes) {
  const digest = sha3_256(bytes);
  return bytesToHex(digest);
}

export function shortFingerprint(bytes) {
  const hex = fingerprintSha3(bytes);
  return `${hex.slice(0, 8)}:${hex.slice(8, 16)}:${hex.slice(-8)}`;
}

// ── NIST & Solana Post-Quantum Algorithm Catalog ─────────────────────

export const PQ_SCHEME_CATALOG = {
  'falcon-512': {
    id: 4,
    code: 'falcon-512',
    name: 'Falcon-512 (NTRU Lattice)',
    standard: 'FN-DSA / FIPS 206 (draft), Falcon round 3',
    family: 'NTRU Lattice (GPV over NTRU)',
    quantumSecurityBits: 128,
    publicKeyBytes: 897,
    secretKeyBytes: 1281,
    signatureBytes: 666,
    storedIdentityBytes: 1024,
    nextKeyBytes: 0,
    verifyComputeUnits: 170_000,
    initComputeUnits: 55_000,
    rotatesKey: false,
    fitsLegacySolanaTx: true,
    description: 'Compact NTRU-lattice signature. 897B wire public key, 666B zero-padded signature. About 170K CU per Vector advance and 55K CU at initialize (Vector README).'
  },
  'ml-dsa-44': {
    id: 5,
    code: 'ml-dsa-44',
    name: 'ML-DSA-44 (Dilithium2)',
    standard: 'NIST FIPS 204',
    family: 'Module-LWE / Module-SIS Lattice',
    quantumSecurityBits: 128,
    publicKeyBytes: 1312,
    secretKeyBytes: 2560,
    signatureBytes: 2420,
    storedIdentityBytes: 21856,
    nextKeyBytes: 0,
    verifyComputeUnits: 262_000,
    initComputeUnits: 1_100_000,
    rotatesKey: false,
    fitsLegacySolanaTx: false,
    description: 'NIST primary post-quantum signature standard. Uses 21,932B prepared NTT account state on Solana and executes via V1 transactions (4,096B limit).'
  },
  'winternitz': {
    id: 6,
    code: 'winternitz',
    name: 'Winternitz WOTS (DKKW25)',
    standard: 'DKKW25 Target-Sum Keccak-256',
    family: 'Hash-Based One-Time Signature',
    quantumSecurityBits: null,
    publicKeyBytes: 41,
    secretKeyBytes: 828,
    signatureBytes: 849,
    storedIdentityBytes: 41,
    nextKeyBytes: 41,
    verifyComputeUnits: null,
    initComputeUnits: null,
    rotatesKey: true,
    fitsLegacySolanaTx: true,
    description: 'One-time Keccak-256 hash-based signature (DKKW25 target-sum). No lattice or curve assumptions. Each key signs once; every Advance rotates to a new 41-byte key.'
  },
  'xmss': {
    id: 7,
    code: 'xmss',
    name: 'XMSS-256 (Merkle Hash Tree)',
    standard: 'Generalized XMSS (Height 8, 256 Leaves)',
    family: 'Stateful Hash-Based Merkle Tree',
    quantumSecurityBits: null,
    publicKeyBytes: 41,
    secretKeyBytes: 196640,
    signatureBytes: 1037,
    storedIdentityBytes: 45,
    nextKeyBytes: 41,
    verifyComputeUnits: null,
    initComputeUnits: null,
    rotatesKey: true,
    fitsLegacySolanaTx: false,
    description: '256 one-time Winternitz leaves under one 41-byte root. The account stores the next allowed leaf; after the last leaf the key must rotate. Not RFC 8391 compatible.'
  },
  'ml-dsa-65': {
    id: 8,
    code: 'ml-dsa-65',
    name: 'ML-DSA-65 (Dilithium3)',
    standard: 'NIST FIPS 204 (CNSA 2.0)',
    family: 'Module-LWE Lattice',
    quantumSecurityBits: 192,
    publicKeyBytes: 1952,
    secretKeyBytes: 4032,
    signatureBytes: 3309,
    storedIdentityBytes: 1952,
    nextKeyBytes: 0,
    verifyComputeUnits: null,
    initComputeUnits: 0,
    rotatesKey: false,
    fitsLegacySolanaTx: false,
    description: 'NIST Category 3 lattice signature used for NTRU root identity cards, Dual-Signed .ntru envelopes, and MCP server receipts.'
  },
  'slh-dsa-sha2-128f': {
    id: 9,
    code: 'slh-dsa-sha2-128f',
    name: 'SLH-DSA-SHA2-128f (SPHINCS+)',
    standard: 'NIST FIPS 205',
    family: 'Stateless Hash-Based Signature',
    quantumSecurityBits: 128,
    publicKeyBytes: 32,
    secretKeyBytes: 64,
    signatureBytes: 17088,
    storedIdentityBytes: 32,
    nextKeyBytes: 0,
    verifyComputeUnits: 0,
    initComputeUnits: 0,
    rotatesKey: false,
    fitsLegacySolanaTx: false,
    description: 'Stateless hash-based co-signature resting solely on SHA-256 preimage resistance. Paired alongside ML-DSA-65 in every NTRU file signature (.ntrus) and vault envelope (.ntru).'
  },
  'x-wing': {
    id: 10,
    code: 'x-wing',
    name: 'X-Wing Hybrid KEM (ML-KEM-768 + X25519)',
    standard: 'NIST FIPS 203 + RFC 7748',
    family: 'Hybrid Module-LWE + ECDH',
    quantumSecurityBits: 192,
    publicKeyBytes: 1216,
    secretKeyBytes: 32,
    ciphertextBytes: 1120,
    sharedSecretBytes: 32,
    rotatesKey: false,
    fitsLegacySolanaTx: false,
    description: 'Combines ML-KEM-768 lattice encapsulation with classical X25519. Breaking an envelope requires breaking BOTH elliptic-curve Diffie-Hellman and 768-dimensional module lattices.'
  }
};

// ── Solana Vector PDA & Sysvar Digest Engine ─────────────────────────

export const UPSTREAM_VECTOR_PROGRAM_ID_B58 = 'vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV';
export let VECTOR_PROGRAM_ID_B58 = UPSTREAM_VECTOR_PROGRAM_ID_B58;
export let VECTOR_PROGRAM_ID_BYTES = base58Decode(VECTOR_PROGRAM_ID_B58);

export function setVectorProgramId(b58) {
  VECTOR_PROGRAM_ID_BYTES = base58Decode(b58);
  VECTOR_PROGRAM_ID_B58 = b58;
}
export const VECTOR_HEADER_LEN = 76;
export const VECTOR_PDA_SEED = utf8ToBytes('vector');
export const SIGNED_PREFIX = utf8ToBytes('vector:');
const PDA_MARKER = utf8ToBytes('ProgramDerivedAddress');

export function isOnEd25519Curve(point32) {
  try {
    ed25519.Point.fromBytes(point32);
    return true;
  } catch {
    return false;
  }
}

/**
 * Synchronous Solana Program Derived Address (PDA) derivation.
 * Seeds: `["vector", [schemeId], sha256(identity)]` under `vectorcLBXJ2TuoKuUygkEi6FWqvBnbHDEDWoYamfjV`.
 */
export function findProgramAddressSync(seeds, programIdBytes) {
  programIdBytes = programIdBytes || VECTOR_PROGRAM_ID_BYTES;
  const totalLen = seeds.reduce((n, s) => n + s.length, 0) + 1 + programIdBytes.length + PDA_MARKER.length;
  const buf = new Uint8Array(totalLen);
  let off = 0;
  for (const s of seeds) {
    buf.set(s, off);
    off += s.length;
  }
  const bumpOffset = off;
  off += 1;
  buf.set(programIdBytes, off);
  off += programIdBytes.length;
  buf.set(PDA_MARKER, off);

  for (let bump = 255; bump >= 0; bump--) {
    buf[bumpOffset] = bump;
    const hash = sha256(buf);
    if (!isOnEd25519Curve(hash)) {
      return { address: base58Encode(hash), bytes: hash, bump };
    }
  }
  throw new Error('Unable to find viable PDA bump seed');
}

export function deriveVectorVaultPda(schemeCode, identityBytes) {
  const scheme = PQ_SCHEME_CATALOG[schemeCode];
  if (!scheme || scheme.id > 7) throw new Error(`Not a Vector account scheme: ${schemeCode}`);
  if (identityBytes.length !== scheme.publicKeyBytes) {
    throw new Error(`Invalid ${scheme.name} public key length: expected ${scheme.publicKeyBytes}B, got ${identityBytes.length}B`);
  }
  const identitySeed = sha256(identityBytes);
  const vectorPda = findProgramAddressSync([
    VECTOR_PDA_SEED,
    Uint8Array.of(scheme.id),
    identitySeed
  ]);
  const systemPda = findProgramAddressSync([vectorPda.bytes]);

  return {
    programId: VECTOR_PROGRAM_ID_B58,
    schemeId: scheme.id,
    schemeCode: scheme.code,
    schemeName: scheme.name,
    identityLength: identityBytes.length,
    identitySha256Hex: bytesToHex(identitySeed),
    vectorPda: vectorPda.address,
    vectorBump: vectorPda.bump,
    systemVaultPda: systemPda.address,
    systemBump: systemPda.bump,
    accountSizeBytes: VECTOR_HEADER_LEN + scheme.storedIdentityBytes,
    signatureSizeBytes: scheme.signatureBytes
  };
}

// ── Key Generation, Signing & Verification across all PQ Schemes ─────

/**
 * Deterministically derive a complete NTRU Root Identity from a 32-byte master seed:
 * - X-Wing (ML-KEM-768 + X25519) keypair for post-quantum hybrid encryption
 * - Falcon-512 (NTRU lattice) keypair for compact Solana Vector smart accounts
 * - ML-DSA-65 (FIPS 204) keypair for identity attestations & envelope signatures
 * - SLH-DSA-SHA2-128f (FIPS 205) keypair for hash-based dual signatures
 * - Winternitz WOTS (DKKW25) one-time keypair for 34.8K CU Solana Vector accounts
 */
export function deriveRootIdentity(masterSeed32) {
  const seed = masterSeed32 ? new Uint8Array(masterSeed32) : randomBytes(32);
  if (seed.length !== 32) throw new Error('Master seed must be exactly 32 bytes');

  const xwingSeed = hkdf(sha3_256, seed, utf8ToBytes('ntru-salt-v1'), utf8ToBytes('x-wing-kem'), 32);
  const mldsa65Seed = hkdf(sha3_256, seed, utf8ToBytes('ntru-salt-v1'), utf8ToBytes('ml-dsa-65'), 32);
  const mldsa44Seed = hkdf(sha3_256, seed, utf8ToBytes('ntru-salt-v1'), utf8ToBytes('ml-dsa-44'), 32);
  const slhSeed = hkdf(sha3_256, seed, utf8ToBytes('ntru-salt-v1'), utf8ToBytes('slh-dsa-128f'), 48);
  const falconSeed = hkdf(sha3_256, seed, utf8ToBytes('ntru-salt-v1'), utf8ToBytes('falcon-512'), 48);
  const wotsSecrets = hkdf(sha3_256, seed, utf8ToBytes('ntru-salt-v1'), utf8ToBytes('wots-secrets'), 828);
  const wotsParam = hkdf(sha3_256, seed, utf8ToBytes('ntru-salt-v1'), utf8ToBytes('wots-param'), winternitz.PARAMETER_LEN);

  const xwing = ml_kem768_x25519.keygen(xwingSeed);
  const mldsa65 = ml_dsa65.keygen(mldsa65Seed);
  const mldsa44 = ml_dsa44.keygen(mldsa44Seed);
  const slh = slh_dsa_sha2_128f.keygen(slhSeed);
  const falcon = falcon512.keygen(falconSeed);
  const wotsSk = winternitzHazmat.SecretKey.fromSecrets(wotsSecrets, wotsParam);
  const wotsVk = wotsSk.verifyingKey().toBytes();

  const falconVault = deriveVectorVaultPda('falcon-512', falcon.publicKey);
  const mldsa44Vault = deriveVectorVaultPda('ml-dsa-44', mldsa44.publicKey);
  const wotsVault = deriveVectorVaultPda('winternitz', wotsVk);

  const cardPayload = concatBytes(
    utf8ToBytes('NTRU-KEYCARD-V1:'),
    xwing.publicKey,
    falcon.publicKey,
    mldsa65.publicKey,
    slh.publicKey,
    wotsVk
  );
  const idFingerprint = shortFingerprint(cardPayload);

  return {
    seedHex: bytesToHex(seed),
    fingerprint: idFingerprint,
    keyCard: {
      version: 'ntru-keycard-v1',
      fingerprint: idFingerprint,
      xwingPublicKeyB64: bytesToBase64(xwing.publicKey),
      falcon512PublicKeyB64: bytesToBase64(falcon.publicKey),
      mldsa65PublicKeyB64: bytesToBase64(mldsa65.publicKey),
      mldsa44PublicKeyB64: bytesToBase64(mldsa44.publicKey),
      slhDsaPublicKeyHex: bytesToHex(slh.publicKey),
      winternitzPublicKeyHex: bytesToHex(wotsVk),
      vaults: {
        falcon512: falconVault,
        mldsa44: mldsa44Vault,
        winternitz: wotsVault
      }
    },
    secrets: {
      xwingSecretKey: xwing.secretKey,
      falcon512SecretKey: falcon.secretKey,
      mldsa65SecretKey: mldsa65.secretKey,
      mldsa44SecretKey: mldsa44.secretKey,
      slhDsaSecretKey: slh.secretKey,
      winternitzSecrets: wotsSecrets,
      winternitzParam: wotsParam
    }
  };
}

/**
 * Lock a 32-byte master seed with a user passphrase using scrypt + AES-256-GCM.
 */
export function lockSeedWithPassphrase(seed32, passphrase) {
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = scrypt(utf8ToBytes(passphrase), salt, { N: 16384, r: 8, p: 1, dkLen: 32 });
  const cipher = gcm(key, nonce, utf8ToBytes('ntru-seed-lock-v1'));
  const ciphertext = cipher.encrypt(seed32);
  return {
    kdf: 'scrypt-n16384-r8-p1',
    cipher: 'aes-256-gcm',
    saltHex: bytesToHex(salt),
    nonceHex: bytesToHex(nonce),
    ciphertextHex: bytesToHex(ciphertext)
  };
}

export function unlockSeedWithPassphrase(lockedObj, passphrase) {
  const salt = hexToBytes(lockedObj.saltHex);
  const nonce = hexToBytes(lockedObj.nonceHex);
  const ciphertext = hexToBytes(lockedObj.ciphertextHex);
  const key = scrypt(utf8ToBytes(passphrase), salt, { N: 16384, r: 8, p: 1, dkLen: 32 });
  const cipher = gcm(key, nonce, utf8ToBytes('ntru-seed-lock-v1'));
  return cipher.decrypt(ciphertext);
}

/**
 * Generate a standalone keypair for any supported scheme (`falcon-512`, `ml-dsa-44`, `ml-dsa-65`, `slh-dsa-sha2-128f`, `winternitz`, `xmss`, `x-wing`).
 */
export function generateSchemeKeypair(schemeCode) {
  const t0 = performance.now();
  if (schemeCode === 'falcon-512') {
    const kp = falcon512.keygen();
    const vault = deriveVectorVaultPda('falcon-512', kp.publicKey);
    return {
      scheme: 'falcon-512',
      publicKeyBytes: kp.publicKey,
      secretKeyBytes: kp.secretKey,
      publicKeyB64: bytesToBase64(kp.publicKey),
      secretKeyB64: bytesToBase64(kp.secretKey),
      fingerprint: shortFingerprint(kp.publicKey),
      vault,
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'ml-dsa-44') {
    const kp = ml_dsa44.keygen();
    const vault = deriveVectorVaultPda('ml-dsa-44', kp.publicKey);
    return {
      scheme: 'ml-dsa-44',
      publicKeyBytes: kp.publicKey,
      secretKeyBytes: kp.secretKey,
      publicKeyB64: bytesToBase64(kp.publicKey),
      secretKeyB64: bytesToBase64(kp.secretKey),
      fingerprint: shortFingerprint(kp.publicKey),
      vault,
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'ml-dsa-65') {
    const kp = ml_dsa65.keygen();
    return {
      scheme: 'ml-dsa-65',
      publicKeyBytes: kp.publicKey,
      secretKeyBytes: kp.secretKey,
      publicKeyB64: bytesToBase64(kp.publicKey),
      secretKeyB64: bytesToBase64(kp.secretKey),
      fingerprint: shortFingerprint(kp.publicKey),
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'slh-dsa-sha2-128f') {
    const kp = slh_dsa_sha2_128f.keygen();
    return {
      scheme: 'slh-dsa-sha2-128f',
      publicKeyBytes: kp.publicKey,
      secretKeyBytes: kp.secretKey,
      publicKeyB64: bytesToBase64(kp.publicKey),
      secretKeyB64: bytesToBase64(kp.secretKey),
      fingerprint: shortFingerprint(kp.publicKey),
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'winternitz') {
    const sk = winternitzHazmat.SecretKey.generate(fillRandom);
    const vkBytes = sk.verifyingKey().toBytes();
    const secretCombined = concatBytes(sk.secrets, sk.parameter);
    const vault = deriveVectorVaultPda('winternitz', vkBytes);
    return {
      scheme: 'winternitz',
      publicKeyBytes: vkBytes,
      secretKeyBytes: secretCombined,
      publicKeyB64: bytesToBase64(vkBytes),
      secretKeyB64: bytesToBase64(secretCombined),
      fingerprint: shortFingerprint(vkBytes),
      vault,
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'xmss') {
    const sk = xmssHazmat.SecretKey.generate(fillRandom);
    const vkBytes = sk.verifyingKey().toBytes();
    const secretCombined = concatBytes(sk.secrets, sk.parameter);
    const vault = deriveVectorVaultPda('xmss', vkBytes);
    return {
      scheme: 'xmss',
      publicKeyBytes: vkBytes,
      secretKeyBytes: secretCombined,
      publicKeyB64: bytesToBase64(vkBytes),
      secretKeyB64: bytesToBase64(secretCombined),
      fingerprint: shortFingerprint(vkBytes),
      leavesTotal: xmss.LEAVES,
      nextLeaf: 0,
      vault,
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'x-wing') {
    const kp = ml_kem768_x25519.keygen();
    return {
      scheme: 'x-wing',
      publicKeyBytes: kp.publicKey,
      secretKeyBytes: kp.secretKey,
      publicKeyB64: bytesToBase64(kp.publicKey),
      secretKeyB64: bytesToBase64(kp.secretKey),
      fingerprint: shortFingerprint(kp.publicKey),
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  throw new Error(`Unsupported scheme: ${schemeCode}`);
}

/**
 * Sign a Vector Advance authorization or arbitrary message using the specified scheme.
 * For `falcon-512`, produces the 666-byte zero-padded wire signature verified by `solana-falcon512`.
 * For `winternitz` and `xmss`, signs the 32-byte `SHA256("vector:" || digest)`.
 */
export function signWithScheme({
  schemeCode,
  secretKeyBytes,
  messageBytes,
  isVectorDigest = false,
  xmssLeafIndex = 0
}) {
  const t0 = performance.now();
  const payload = isVectorDigest ? concatBytes(SIGNED_PREFIX, messageBytes) : messageBytes;

  if (schemeCode === 'falcon-512') {
    const detached = falcon512.sign(payload, secretKeyBytes);
    const padded = new Uint8Array(666);
    padded.set(detached, 0);
    return {
      scheme: 'falcon-512',
      signatureBytes: padded,
      rawSignatureLength: detached.length,
      wireSignatureLength: 666,
      signatureB64: bytesToBase64(padded),
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'ml-dsa-44') {
    const sig = ml_dsa44.sign(payload, secretKeyBytes);
    return {
      scheme: 'ml-dsa-44',
      signatureBytes: sig,
      wireSignatureLength: sig.length,
      signatureB64: bytesToBase64(sig),
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'ml-dsa-65') {
    const sig = ml_dsa65.sign(payload, secretKeyBytes);
    return {
      scheme: 'ml-dsa-65',
      signatureBytes: sig,
      wireSignatureLength: sig.length,
      signatureB64: bytesToBase64(sig),
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'slh-dsa-sha2-128f') {
    const sig = slh_dsa_sha2_128f.sign(payload, secretKeyBytes);
    return {
      scheme: 'slh-dsa-sha2-128f',
      signatureBytes: sig,
      wireSignatureLength: sig.length,
      signatureB64: bytesToBase64(sig),
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'winternitz') {
    const digest32 = payload.length === 32 && !isVectorDigest ? payload : sha256(payload);
    const secrets = secretKeyBytes.subarray(0, secretKeyBytes.length - winternitz.PARAMETER_LEN);
    const param = secretKeyBytes.subarray(secretKeyBytes.length - winternitz.PARAMETER_LEN);
    const sk = winternitzHazmat.SecretKey.fromSecrets(secrets, param);
    const sig = sk.signAt(0, digest32, fillRandom).toBytes();
    return {
      scheme: 'winternitz',
      signatureBytes: sig,
      wireSignatureLength: sig.length,
      signatureB64: bytesToBase64(sig),
      signedDigestHex: bytesToHex(digest32),
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  if (schemeCode === 'xmss') {
    const digest32 = payload.length === 32 && !isVectorDigest ? payload : sha256(payload);
    const secrets = secretKeyBytes.subarray(0, secretKeyBytes.length - xmss.PARAMETER_LEN);
    const param = secretKeyBytes.subarray(secretKeyBytes.length - xmss.PARAMETER_LEN);
    const sk = xmssHazmat.SecretKey.fromSecrets(secrets, param);
    const sig = sk.signAt(xmssLeafIndex, digest32, fillRandom).toBytes();
    return {
      scheme: 'xmss',
      signatureBytes: sig,
      wireSignatureLength: sig.length,
      leafIndex: xmssLeafIndex,
      signatureB64: bytesToBase64(sig),
      signedDigestHex: bytesToHex(digest32),
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
  throw new Error(`Unsupported signing scheme: ${schemeCode}`);
}

export function trimFalconPadding(sig666) {
  let end = sig666.length;
  while (end > 0 && sig666[end - 1] === 0) end--;
  return sig666.subarray(0, end);
}

/**
 * Verify a post-quantum signature offline using exact onchain rules.
 */
export function verifyWithScheme({
  schemeCode,
  publicKeyBytes,
  messageBytes,
  signatureBytes,
  isVectorDigest = false
}) {
  const t0 = performance.now();
  const payload = isVectorDigest ? concatBytes(SIGNED_PREFIX, messageBytes) : messageBytes;

  try {
    let valid = false;
    if (schemeCode === 'falcon-512') {
      const trimmed = signatureBytes.length === 666 ? trimFalconPadding(signatureBytes) : signatureBytes;
      valid = falcon512.verify(trimmed, payload, publicKeyBytes);
    } else if (schemeCode === 'ml-dsa-44') {
      valid = ml_dsa44.verify(signatureBytes, payload, publicKeyBytes);
    } else if (schemeCode === 'ml-dsa-65') {
      valid = ml_dsa65.verify(signatureBytes, payload, publicKeyBytes);
    } else if (schemeCode === 'slh-dsa-sha2-128f') {
      valid = slh_dsa_sha2_128f.verify(signatureBytes, payload, publicKeyBytes);
    } else if (schemeCode === 'winternitz') {
      const digest32 = payload.length === 32 && !isVectorDigest ? payload : sha256(payload);
      winternitz.VerifyingKey.fromBytes(publicKeyBytes).verify(
        digest32,
        winternitz.Signature.fromBytes(signatureBytes)
      );
      valid = true;
    } else if (schemeCode === 'xmss') {
      const digest32 = payload.length === 32 && !isVectorDigest ? payload : sha256(payload);
      xmss.VerifyingKey.fromBytes(publicKeyBytes).verify(
        digest32,
        xmss.Signature.fromBytes(signatureBytes)
      );
      valid = true;
    } else {
      throw new Error(`Unsupported verification scheme: ${schemeCode}`);
    }
    return {
      valid: Boolean(valid),
      scheme: schemeCode,
      publicKeyBytes: publicKeyBytes.length,
      signatureBytes: signatureBytes.length,
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  } catch (err) {
    return {
      valid: false,
      scheme: schemeCode,
      error: err.message,
      elapsedMs: Number((performance.now() - t0).toFixed(2))
    };
  }
}

// ── X-Wing Hybrid Envelope (.ntru) & Dual-Signed Detached Signatures (.ntrus) ──

/**
 * Seal a message, file, or time capsule into a portable NTRU Hybrid Envelope:
 * - Key agreement: X-Wing (ML-KEM-768 + X25519) per recipient (1,120B ciphertext per slot)
 * - Content cipher: AES-256-GCM with HKDF-SHA3-256 key derivation and authenticated header
 * - Signature: Falcon-512 (666B) + ML-DSA-65 (3,309B) over the canonical envelope digest
 */
export function sealNtruEnvelope({
  plaintextBytes,
  recipientXwingPubkeysB64,
  senderIdentity,
  title = 'Sealed NTRU Envelope',
  openAfterIso = null,
  includeSlhDsa = false
}) {
  const t0 = performance.now();
  const contentBytes = typeof plaintextBytes === 'string' ? utf8ToBytes(plaintextBytes) : plaintextBytes;
  const contentKey = randomBytes(32);
  const contentNonce = randomBytes(12);
  const createdAt = new Date().toISOString();

  const recipientSlots = recipientXwingPubkeysB64.map((pubB64) => {
    const pubBytes = base64ToBytes(pubB64);
    if (pubBytes.length !== 1216) {
      throw new Error(`X-Wing public key must be 1216 bytes, got ${pubBytes.length}`);
    }
    const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(pubBytes);
    const wrapKey = hkdf(sha3_256, sharedSecret, contentNonce, utf8ToBytes('ntru-xwing-slot-v1'), 32);
    const slotNonce = randomBytes(12);
    const wrappedContentKey = gcm(wrapKey, slotNonce, utf8ToBytes('ntru-slot-key')).encrypt(contentKey);
    return {
      recipientFingerprint: shortFingerprint(pubBytes),
      kemCiphertextB64: bytesToBase64(cipherText),
      slotNonceHex: bytesToHex(slotNonce),
      wrappedKeyHex: bytesToHex(wrappedContentKey)
    };
  });

  const aadObject = {
    v: 'NTRU-ENVELOPE-V1',
    alg: 'X-Wing(ML-KEM-768+X25519)+AES-256-GCM',
    createdAt,
    openAfterIso,
    title,
    senderFingerprint: senderIdentity.fingerprint,
    recipientCount: recipientSlots.length
  };
  const aadBytes = utf8ToBytes(JSON.stringify(aadObject));
  const encryptedBody = gcm(contentKey, contentNonce, aadBytes).encrypt(contentBytes);

  const signTranscript = sha3_256(
    concatBytes(
      aadBytes,
      contentNonce,
      encryptedBody,
      utf8ToBytes(JSON.stringify(recipientSlots))
    )
  );

  const falconSig = falcon512.sign(signTranscript, senderIdentity.secrets.falcon512SecretKey);
  const mldsaSig = ml_dsa65.sign(signTranscript, senderIdentity.secrets.mldsa65SecretKey);
  const slhSig = includeSlhDsa
    ? slh_dsa_sha2_128f.sign(signTranscript, senderIdentity.secrets.slhDsaSecretKey)
    : null;

  const envelope = {
    header: aadObject,
    sender: {
      fingerprint: senderIdentity.fingerprint,
      falcon512PublicKeyB64: senderIdentity.keyCard.falcon512PublicKeyB64,
      mldsa65PublicKeyB64: senderIdentity.keyCard.mldsa65PublicKeyB64,
      slhDsaPublicKeyHex: includeSlhDsa ? senderIdentity.keyCard.slhDsaPublicKeyHex : undefined
    },
    recipients: recipientSlots,
    nonceHex: bytesToHex(contentNonce),
    ciphertextB64: bytesToBase64(encryptedBody),
    transcriptSha3Hex: bytesToHex(signTranscript),
    signatures: {
      falcon512B64: bytesToBase64(falconSig),
      mldsa65B64: bytesToBase64(mldsaSig),
      slhDsaB64: slhSig ? bytesToBase64(slhSig) : undefined
    },
    metrics: {
      plaintextBytes: contentBytes.length,
      ciphertextBytes: encryptedBody.length,
      kemCiphertextBytes: recipientSlots.length * 1120,
      falconSigBytes: falconSig.length,
      mldsa65SigBytes: mldsaSig.length,
      slhDsaSigBytes: slhSig ? slhSig.length : 0,
      sealElapsedMs: Number((performance.now() - t0).toFixed(2))
    }
  };

  return envelope;
}

/**
 * Verify and open an NTRU Hybrid Envelope using the recipient's X-Wing secret key.
 */
export function openNtruEnvelope({ envelope, recipientXwingSecretKey, recipientXwingPubkeyB64 }) {
  const t0 = performance.now();
  const aadBytes = utf8ToBytes(JSON.stringify(envelope.header));
  const contentNonce = hexToBytes(envelope.nonceHex);
  const encryptedBody = base64ToBytes(envelope.ciphertextB64);

  const recomputedTranscript = sha3_256(
    concatBytes(
      aadBytes,
      contentNonce,
      encryptedBody,
      utf8ToBytes(JSON.stringify(envelope.recipients))
    )
  );

  if (bytesToHex(recomputedTranscript) !== envelope.transcriptSha3Hex) {
    return { ok: false, error: 'Envelope transcript hash mismatch (header or ciphertext was tampered with)' };
  }

  const falconPub = base64ToBytes(envelope.sender.falcon512PublicKeyB64);
  const mldsaPub = base64ToBytes(envelope.sender.mldsa65PublicKeyB64);
  const falconSig = base64ToBytes(envelope.signatures.falcon512B64);
  const mldsaSig = base64ToBytes(envelope.signatures.mldsa65B64);

  const falconOk = falcon512.verify(falconSig, recomputedTranscript, falconPub);
  const mldsaOk = ml_dsa65.verify(mldsaSig, recomputedTranscript, mldsaPub);

  let slhOk = true;
  if (envelope.signatures.slhDsaB64 && envelope.sender.slhDsaPublicKeyHex) {
    slhOk = slh_dsa_sha2_128f.verify(
      base64ToBytes(envelope.signatures.slhDsaB64),
      recomputedTranscript,
      hexToBytes(envelope.sender.slhDsaPublicKeyHex)
    );
  }

  if (!falconOk || !mldsaOk || !slhOk) {
    return {
      ok: false,
      falconVerified: falconOk,
      mldsa65Verified: mldsaOk,
      slhDsaVerified: slhOk,
      error: 'Post-quantum signature verification failed'
    };
  }

  // Match recipient slot
  const targetFp = recipientXwingPubkeyB64
    ? shortFingerprint(base64ToBytes(recipientXwingPubkeyB64))
    : null;
  const slotsToTry = targetFp
    ? envelope.recipients.filter((s) => s.recipientFingerprint === targetFp)
    : envelope.recipients;

  for (const slot of slotsToTry) {
    try {
      const kemCt = base64ToBytes(slot.kemCiphertextB64);
      const sharedSecret = ml_kem768_x25519.decapsulate(kemCt, recipientXwingSecretKey);
      const wrapKey = hkdf(sha3_256, sharedSecret, contentNonce, utf8ToBytes('ntru-xwing-slot-v1'), 32);
      const contentKey = gcm(wrapKey, hexToBytes(slot.slotNonceHex), utf8ToBytes('ntru-slot-key')).decrypt(
        hexToBytes(slot.wrappedKeyHex)
      );
      const plaintextBytes = gcm(contentKey, contentNonce, aadBytes).decrypt(encryptedBody);
      return {
        ok: true,
        falconVerified: falconOk,
        mldsa65Verified: mldsaOk,
        slhDsaVerified: slhOk,
        senderFingerprint: envelope.sender.fingerprint,
        header: envelope.header,
        plaintextBytes,
        plaintextUtf8: bytesToUtf8(plaintextBytes),
        openElapsedMs: Number((performance.now() - t0).toFixed(2))
      };
    } catch {
      // Try next recipient slot if any
    }
  }

  return {
    ok: false,
    falconVerified: falconOk,
    mldsa65Verified: mldsaOk,
    error: 'Envelope signatures are valid, but this X-Wing key is not among the recipient slots'
  };
}

/**
 * Dual-sign a file or statement without encrypting it (.ntrus detached signature):
 * Signs SHA3-256(fileBytes) with BOTH Falcon-512 (lattice) and SLH-DSA-SHA2-128f (stateless hash-based).
 */
export function createDualDetachedSignature({ fileBytes, fileName = 'document.bin', senderIdentity }) {
  const t0 = performance.now();
  const raw = typeof fileBytes === 'string' ? utf8ToBytes(fileBytes) : fileBytes;
  const sha256Hex = bytesToHex(sha256(raw));
  const sha3Hex = bytesToHex(sha3_256(raw));
  const statementBytes = utf8ToBytes(`NTRU-DUAL-SIG-V1:${sha256Hex}:${sha3Hex}`);

  const falconSig = falcon512.sign(statementBytes, senderIdentity.secrets.falcon512SecretKey);
  const mldsaSig = ml_dsa65.sign(statementBytes, senderIdentity.secrets.mldsa65SecretKey);
  const slhSig = slh_dsa_sha2_128f.sign(statementBytes, senderIdentity.secrets.slhDsaSecretKey);

  return {
    format: 'ntru-detached-sig-v1',
    fileName,
    fileSize: raw.length,
    sha256Hex,
    sha3_256Hex: sha3Hex,
    signedAt: new Date().toISOString(),
    signer: {
      fingerprint: senderIdentity.fingerprint,
      falcon512PublicKeyB64: senderIdentity.keyCard.falcon512PublicKeyB64,
      mldsa65PublicKeyB64: senderIdentity.keyCard.mldsa65PublicKeyB64,
      slhDsaPublicKeyHex: senderIdentity.keyCard.slhDsaPublicKeyHex
    },
    signatures: {
      falcon512B64: bytesToBase64(falconSig),
      mldsa65B64: bytesToBase64(mldsaSig),
      slhDsaB64: bytesToBase64(slhSig)
    },
    elapsedMs: Number((performance.now() - t0).toFixed(2))
  };
}

export function verifyDualDetachedSignature({ fileBytes, detachedSig }) {
  const t0 = performance.now();
  const raw = typeof fileBytes === 'string' ? utf8ToBytes(fileBytes) : fileBytes;
  const sha256Hex = bytesToHex(sha256(raw));
  const sha3Hex = bytesToHex(sha3_256(raw));

  if (sha256Hex !== detachedSig.sha256Hex || sha3Hex !== detachedSig.sha3_256Hex) {
    return {
      valid: false,
      hashMatch: false,
      error: 'File digest does not match signed digest (1 or more bytes modified)'
    };
  }

  const statementBytes = utf8ToBytes(`NTRU-DUAL-SIG-V1:${sha256Hex}:${sha3Hex}`);
  const falconOk = falcon512.verify(
    base64ToBytes(detachedSig.signatures.falcon512B64),
    statementBytes,
    base64ToBytes(detachedSig.signer.falcon512PublicKeyB64)
  );
  const mldsaOk = ml_dsa65.verify(
    base64ToBytes(detachedSig.signatures.mldsa65B64),
    statementBytes,
    base64ToBytes(detachedSig.signer.mldsa65PublicKeyB64)
  );
  const slhOk = slh_dsa_sha2_128f.verify(
    base64ToBytes(detachedSig.signatures.slhDsaB64),
    statementBytes,
    hexToBytes(detachedSig.signer.slhDsaPublicKeyHex)
  );

  return {
    valid: Boolean(falconOk && mldsaOk && slhOk),
    hashMatch: true,
    falcon512Valid: Boolean(falconOk),
    mldsa65Valid: Boolean(mldsaOk),
    slhDsaValid: Boolean(slhOk),
    signerFingerprint: detachedSig.signer.fingerprint,
    sha256Hex,
    sha3_256Hex: sha3Hex,
    elapsedMs: Number((performance.now() - t0).toFixed(2))
  };
}
