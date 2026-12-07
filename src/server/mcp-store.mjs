/**
 * NTRU state store and two-tier JSON-RPC MCP tools.
 *
 * Everything in the store comes from real events: scans run by visitors or
 * agents, key cards published with a wallet signature plus an ML-DSA-65
 * proof, NtruBook memos read from Solana, and Vector transactions sent
 * through the relayer. Counters count those events and persist to disk.
 *
 * The server never generates or holds a user's post-quantum secret keys.
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import {
  PQ_SCHEME_CATALOG,
  base58Decode,
  base64ToBytes,
  bytesToHex,
  deriveVectorVaultPda,
  hexToBytes,
  randomBytes,
  sha256,
  utf8ToBytes,
  verifyWithScheme
} from '../core/pq-crypto.mjs';
import { deserializeInstruction, verifyAdvance } from '../core/vector.mjs';
import { TLS_PROBE_SUPPORTED, getServerReceiptKeys, initReceiptKeys, probeDomainPqTls, scanQuantumTarget } from './solana-scanner.mjs';
import { readNtruMemoTx } from './ntrubook.mjs';
import { vectorAccountState, vectorStatus } from './relayer.mjs';
import { loadJson, saveJsonSoon } from './persist.mjs';

export const store = {
  scans: [],
  keycards: {},
  ntruBook: [],
  vectorActivity: [],
  stats: {
    scans: 0,
    toolCalls: 0,
    keycards: 0,
    ntruBookRecords: 0,
    vectorTransactions: 0
  },
  challenges: new Map(),
  sessions: new Map()
};

let loaded = null;

export function loadStore() {
  if (!loaded) {
    loaded = (async () => {
      const saved = await loadJson('store.json', {});
      store.scans = saved.scans || [];
      store.keycards = saved.keycards || {};
      store.ntruBook = saved.ntruBook || [];
      store.vectorActivity = saved.vectorActivity || [];
      Object.assign(store.stats, saved.stats || {});
      await initReceiptKeys();
    })();
  }
  return loaded;
}

export function persistStore() {
  saveJsonSoon('store.json', () => ({
    scans: store.scans,
    keycards: store.keycards,
    ntruBook: store.ntruBook,
    vectorActivity: store.vectorActivity,
    stats: store.stats
  }));
}

const BOOTSTRAP_TARGETS = [
  'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
  'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB',
  'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4',
  '6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P',
  'So11111111111111111111111111111111111111112'
];

let bootstrapped = false;

/** On an empty store, run real scans of a few well-known targets so the feed is not blank. */
export async function ensureBootstrapped() {
  await loadStore();
  if (bootstrapped) return;
  bootstrapped = true;
  if (store.scans.length) return;
  for (const t of BOOTSTRAP_TARGETS) {
    try {
      const report = await scanQuantumTarget(t);
      if (report.verdict !== 'UNVERIFIED') recordScan(report);
    } catch {
      // a failed bootstrap scan is simply skipped
    }
  }
}

export function recordScan(report) {
  store.scans.unshift(report);
  if (store.scans.length > 80) store.scans.length = 80;
  store.stats.scans += 1;
  persistStore();
  return report;
}

export function recordNtruBook(rec) {
  if (store.ntruBook.some((r) => r.signature === rec.signature)) return rec;
  store.ntruBook.unshift(rec);
  if (store.ntruBook.length > 500) store.ntruBook.length = 500;
  store.stats.ntruBookRecords += 1;
  persistStore();
  return rec;
}

export function recordVectorActivity(entry) {
  store.vectorActivity.unshift({ ...entry, at: new Date().toISOString() });
  if (store.vectorActivity.length > 200) store.vectorActivity.length = 200;
  store.stats.vectorTransactions += 1;
  persistStore();
}

export function keycardBindingMessage(address, keyCard) {
  const cardHash = bytesToHex(sha256(utf8ToBytes(JSON.stringify(keyCard))));
  return { cardHash, message: `ntru-keycard-bind:v1:${address}:${cardHash}` };
}

export function publishKeycard(address, keyCard, mldsaSignatureB64) {
  if (!keyCard?.mldsa65PublicKeyB64 || !keyCard?.xwingPublicKeyB64 || !keyCard?.falcon512PublicKeyB64) {
    throw new Error('keyCard must include xwingPublicKeyB64, falcon512PublicKeyB64 and mldsa65PublicKeyB64');
  }
  const { cardHash, message } = keycardBindingMessage(address, keyCard);
  const ok = verifyWithScheme({
    schemeCode: 'ml-dsa-65',
    publicKeyBytes: base64ToBytes(keyCard.mldsa65PublicKeyB64),
    messageBytes: utf8ToBytes(message),
    signatureBytes: base64ToBytes(mldsaSignatureB64)
  });
  if (!ok.valid) throw new Error('ML-DSA-65 proof does not verify against the key card');
  const entry = { address, keyCard, cardHash, publishedAt: new Date().toISOString() };
  if (!store.keycards[address]) store.stats.keycards += 1;
  store.keycards[address] = entry;
  persistStore();
  return entry;
}

// ── Wallet auth ──────────────────────────────────────────────────────

export function issueChallenge(address) {
  const addr = String(address || '').trim();
  const pk = base58Decode(addr);
  if (pk.length !== 32) throw new Error('Solana base58 address is required');
  const nonceHex = bytesToHex(randomBytes(16));
  const expiresAtMs = Date.now() + 10 * 60_000;
  const message = `NTRU wallet sign-in\nAddress: ${addr}\nNonce: ${nonceHex}\nExpires: ${new Date(expiresAtMs).toISOString()}`;
  store.challenges.set(addr, { message, expiresAtMs });
  return { address: addr, message, expiresAt: new Date(expiresAtMs).toISOString() };
}

export function verifyChallenge(address, message, signatureStr) {
  const addr = String(address || '').trim();
  const chal = store.challenges.get(addr);
  if (!chal || chal.message !== message || Date.now() > chal.expiresAtMs) {
    throw new Error('Challenge mismatch or expired; request a new one');
  }
  const sig = String(signatureStr || '').trim();
  let sigBytes;
  try {
    sigBytes = /[+/=]/.test(sig) || sig.length === 88 ? base64ToBytes(sig) : base58Decode(sig);
  } catch {
    sigBytes = base64ToBytes(sig);
  }
  if (!ed25519.verify(sigBytes, utf8ToBytes(message), base58Decode(addr))) {
    throw new Error('Ed25519 signature does not verify for this address');
  }
  store.challenges.delete(addr);
  const token = 'ntru_sess_' + bytesToHex(randomBytes(24));
  const expiresAtMs = Date.now() + 24 * 3600_000;
  store.sessions.set(token, { address: addr, expiresAtMs });
  return { verified: true, address: addr, sessionToken: token, expiresAt: new Date(expiresAtMs).toISOString() };
}

export function sessionFrom(args, authHeader) {
  const token =
    authHeader && authHeader.toLowerCase().startsWith('bearer ') ? authHeader.slice(7).trim() : args?.sessionToken || null;
  const sess = token && store.sessions.get(token);
  if (!sess) throw new Error('Wallet tier: call agent_auth_challenge and agent_auth_verify, then send Authorization: Bearer <token>');
  if (Date.now() > sess.expiresAtMs) {
    store.sessions.delete(token);
    throw new Error('Session expired; sign in again');
  }
  return sess;
}

// ── MCP tools ────────────────────────────────────────────────────────

const obj = (properties = {}, required = []) => ({ type: 'object', properties, required });

export const MCP_TOOLS = [
  {
    name: 'scan_quantum_exposure',
    tier: 'public',
    description:
      `Scan a Solana address (wallet, SPL/Token-2022 mint, upgradeable program), an Ethereum address, ${TLS_PROBE_SUPPORTED ? 'a Bitcoin address, or a domain' : 'or a Bitcoin address'}. Solana scans read the account and every authority that can change it from live RPC and classify each as a single Ed25519 key, a program-derived address, or not set. Returns a Falcon-512 + ML-DSA-65 signed receipt.`,
    inputSchema: obj({ target: { type: 'string' } }, ['target'])
  },
  {
    name: 'list_recent_scans',
    tier: 'public',
    description: 'Most recent scan reports.',
    inputSchema: obj({ limit: { type: 'number' } })
  },
  {
    name: 'quantum_leaderboard',
    tier: 'public',
    description: 'Scanned targets ranked by exposure score (one entry per target, latest scan).',
    inputSchema: obj({ mode: { type: 'string', enum: ['exposed', 'cleanest'] } })
  },
  {
    name: 'check_pq_tls',
    tier: 'public',
    description: 'Check whether a domain accepts the post-quantum hybrid TLS group X25519MLKEM768 when it is offered alone.',
    inputSchema: obj({ domain: { type: 'string' } }, ['domain'])
  },
  {
    name: 'pq_algorithm_reference',
    tier: 'public',
    description: 'Key, signature and ciphertext sizes for Falcon-512, ML-DSA-44/65, SLH-DSA, Winternitz, XMSS and X-Wing.',
    inputSchema: obj({ scheme: { type: 'string' } })
  },
  {
    name: 'vector_status',
    tier: 'public',
    description: 'Which Vector program ID and cluster NTRU uses, whether the program is deployed there, and the relayer fee-payer address.',
    inputSchema: obj()
  },
  {
    name: 'derive_vector_pda',
    tier: 'public',
    description: 'Derive the Vector account PDA and system PDA for a Falcon-512 or ML-DSA-44 public key.',
    inputSchema: obj({ scheme: { type: 'string', enum: ['falcon-512', 'ml-dsa-44'] }, publicKeyBase64: { type: 'string' } }, ['scheme', 'publicKeyBase64'])
  },
  {
    name: 'vector_account_state',
    tier: 'public',
    description: 'Read a Vector account from chain: whether it exists, its current nonce, and the system PDA balance.',
    inputSchema: obj({ scheme: { type: 'string', enum: ['falcon-512', 'ml-dsa-44'] }, publicKeyBase64: { type: 'string' } }, ['scheme', 'publicKeyBase64'])
  },
  {
    name: 'verify_vector_advance',
    tier: 'public',
    description:
      'Verify a signed Vector Advance offline with the Blueshift SDK rules: pass the instructions (as returned by the NTRU SDK), the signer public key, the account nonce it was signed over, and the fee payer.',
    inputSchema: obj(
      {
        scheme: { type: 'string', enum: ['falcon-512', 'ml-dsa-44'] },
        publicKeyBase64: { type: 'string' },
        nonceHex: { type: 'string' },
        feePayer: { type: 'string' },
        instructions: { type: 'array', items: { type: 'object' } }
      },
      ['scheme', 'publicKeyBase64', 'nonceHex', 'feePayer', 'instructions']
    )
  },
  {
    name: 'lookup_keycard',
    tier: 'public',
    description: 'Get the published NTRU key card (X-Wing, Falcon-512, ML-DSA-65 public keys) for a Solana address, to seal files to it.',
    inputSchema: obj({ address: { type: 'string' } }, ['address'])
  },
  {
    name: 'lookup_ntrubook',
    tier: 'public',
    description: 'Search indexed NtruBook memos (onchain SHA-256 notary records and key-card commitments) by hash, signer or signature.',
    inputSchema: obj({ query: { type: 'string' } })
  },
  {
    name: 'platform_stats',
    tier: 'public',
    description: 'Event counters (scans, key cards, NtruBook records, Vector transactions) and server receipt public keys.',
    inputSchema: obj()
  },
  {
    name: 'agent_auth_challenge',
    tier: 'public',
    description: 'Wallet tier step 1: get a sign-in message for a Solana address.',
    inputSchema: obj({ address: { type: 'string' } }, ['address'])
  },
  {
    name: 'agent_auth_verify',
    tier: 'public',
    description: 'Wallet tier step 2: send the Ed25519 signature of the sign-in message; returns a 24h bearer token.',
    inputSchema: obj({ address: { type: 'string' }, message: { type: 'string' }, signature: { type: 'string' } }, ['address', 'message', 'signature'])
  },
  {
    name: 'agent_status',
    tier: 'wallet',
    description: 'The signed-in address, session expiry, and its published key card if any.',
    inputSchema: obj({ sessionToken: { type: 'string' } })
  },
  {
    name: 'register_ntru_keycard',
    tier: 'wallet',
    description:
      'Publish a key card for the signed-in address. Keys are generated client-side (browser or CLI); send only the public key card and an ML-DSA-65 signature over the binding message returned by agent_status.',
    inputSchema: obj({ keyCard: { type: 'object' }, mldsaSignatureBase64: { type: 'string' }, sessionToken: { type: 'string' } }, ['keyCard', 'mldsaSignatureBase64'])
  }
].filter((t) => TLS_PROBE_SUPPORTED || t.name !== 'check_pq_tls');

export async function executeMcpToolCall(name, args = {}, authHeader = '') {
  await ensureBootstrapped();
  store.stats.toolCalls += 1;
  persistStore();

  switch (name) {
    case 'scan_quantum_exposure':
      return recordScan(await scanQuantumTarget(args.target));
    case 'list_recent_scans': {
      const limit = Math.min(Math.max(Number(args.limit) || 12, 1), 50);
      return { total: store.scans.length, scans: store.scans.slice(0, limit) };
    }
    case 'quantum_leaderboard':
      return { mode: args.mode || 'exposed', targets: leaderboard(args.mode) };
    case 'check_pq_tls':
      return probeDomainPqTls(args.domain);
    case 'pq_algorithm_reference':
      return args.scheme && PQ_SCHEME_CATALOG[args.scheme] ? PQ_SCHEME_CATALOG[args.scheme] : PQ_SCHEME_CATALOG;
    case 'vector_status':
      return vectorStatus();
    case 'derive_vector_pda':
      return deriveVectorVaultPda(args.scheme, base64ToBytes(args.publicKeyBase64));
    case 'vector_account_state':
      return vectorAccountState(args.scheme, args.publicKeyBase64);
    case 'verify_vector_advance':
      return verifyAdvance({
        schemeCode: args.scheme,
        identity: base64ToBytes(args.publicKeyBase64),
        nonce: hexToBytes(args.nonceHex),
        instructions: (args.instructions || []).map(deserializeInstruction),
        feePayerB58: args.feePayer
      });
    case 'lookup_keycard': {
      const entry = store.keycards[String(args.address || '').trim()];
      if (!entry) throw new Error('No key card published for this address');
      return entry;
    }
    case 'lookup_ntrubook': {
      const q = String(args.query || '').trim().toLowerCase();
      const records = q
        ? store.ntruBook.filter((r) => [r.signature, r.signer, r.sha256Hex, r.fileName].some((v) => v && v.toLowerCase().includes(q)))
        : store.ntruBook.slice(0, 50);
      return { count: records.length, records };
    }
    case 'platform_stats':
      return { ...store.stats, serverReceiptKeys: getServerReceiptKeys(), vector: await vectorStatus() };
    case 'agent_auth_challenge':
      return issueChallenge(args.address);
    case 'agent_auth_verify':
      return verifyChallenge(args.address, args.message, args.signature || args.signatureBase64);
    case 'agent_status': {
      const sess = sessionFrom(args, authHeader);
      return {
        address: sess.address,
        expiresAt: new Date(sess.expiresAtMs).toISOString(),
        keycard: store.keycards[sess.address] || null,
        bindingMessageTemplate: `ntru-keycard-bind:v1:${sess.address}:<sha256 hex of JSON.stringify(keyCard)>`
      };
    }
    case 'register_ntru_keycard': {
      const sess = sessionFrom(args, authHeader);
      return publishKeycard(sess.address, args.keyCard, args.mldsaSignatureBase64);
    }
    default:
      throw new Error(`Unknown MCP tool: ${name}`);
  }
}

export function leaderboard(mode) {
  const latest = new Map();
  for (const s of store.scans) if (!latest.has(s.target)) latest.set(s.target, s);
  const list = [...latest.values()].filter((s) => s.verdict !== 'UNVERIFIED');
  list.sort((a, b) => (mode === 'cleanest' ? a.exposureScore - b.exposureScore : b.exposureScore - a.exposureScore));
  return list.slice(0, 10);
}

export async function indexNtruBookTx(signature) {
  const rec = await readNtruMemoTx(signature);
  return recordNtruBook(rec);
}
