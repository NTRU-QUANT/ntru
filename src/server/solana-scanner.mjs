/**
 * NTRU quantum exposure scanner.
 *
 * Solana: live RPC reads only. The address is checked against the Ed25519
 * curve, then every authority that can change the account (SPL mint and
 * freeze authority, Token-2022 extension authorities, upgradeable-program
 * upgrade authority) is read from chain and classified the same way.
 * EVM: outbound nonce via public RPC. Bitcoin: address type. Domains: live
 * TLS handshake. A failed probe is reported as UNVERIFIED, never as clean.
 */

import {
  base58Decode,
  base58Encode,
  bytesToBase64,
  bytesToHex,
  generateSchemeKeypair,
  base64ToBytes,
  isOnEd25519Curve,
  sha256,
  signWithScheme,
  utf8ToBytes,
  VECTOR_PROGRAM_ID_B58
} from '../core/pq-crypto.mjs';
import { loadJson, saveJson } from './persist.mjs';

const solanaEndpoints = () => [
  process.env.SOL_RPC_URL,
  'https://solana-rpc.publicnode.com',
  'https://api.mainnet-beta.solana.com',
  'https://solana.api.onfinality.io/public'
].filter(Boolean);

const evmEndpoints = () => [process.env.ETH_RPC_URL, 'https://ethereum-rpc.publicnode.com'].filter(Boolean);

const SYSTEM_PROGRAM = '11111111111111111111111111111111';
const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
const TOKEN_2022_PROGRAM = 'TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb';
const UPGRADEABLE_LOADER = 'BPFLoaderUpgradeab1e11111111111111111111111';
const NATIVE_MINT = 'So11111111111111111111111111111111111111112';

const KNOWN_OWNERS = {
  [SYSTEM_PROGRAM]: 'System Program',
  [TOKEN_PROGRAM]: 'SPL Token',
  [TOKEN_2022_PROGRAM]: 'Token-2022',
  [UPGRADEABLE_LOADER]: 'BPF Upgradeable Loader',
  SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf: 'Squads v4 multisig',
  SMPLecH534NA9acpos4G6x7uf3LWbCAwZQE9e8ZekMu: 'Squads v3 multisig'
};

// ── Server receipt keys (persisted so receipts stay verifiable across restarts) ──

let RECEIPT_KEYS = null;

export async function initReceiptKeys() {
  if (RECEIPT_KEYS) return;
  const raw = await loadJson('server-receipt-keys.json', null);
  if (raw) {
    RECEIPT_KEYS = {
      falcon: { publicKeyBytes: base64ToBytes(raw.falconPk), secretKeyBytes: base64ToBytes(raw.falconSk), publicKeyB64: raw.falconPk, fingerprint: raw.falconFp },
      mldsa: { publicKeyBytes: base64ToBytes(raw.mldsaPk), secretKeyBytes: base64ToBytes(raw.mldsaSk), publicKeyB64: raw.mldsaPk, fingerprint: raw.mldsaFp }
    };
    return;
  }
  const falcon = generateSchemeKeypair('falcon-512');
  const mldsa = generateSchemeKeypair('ml-dsa-65');
  await saveJson('server-receipt-keys.json', {
    falconPk: falcon.publicKeyB64,
    falconSk: bytesToBase64(falcon.secretKeyBytes),
    falconFp: falcon.fingerprint,
    mldsaPk: mldsa.publicKeyB64,
    mldsaSk: bytesToBase64(mldsa.secretKeyBytes),
    mldsaFp: mldsa.fingerprint
  });
  RECEIPT_KEYS = { falcon, mldsa };
}

export function getServerReceiptKeys() {
  return {
    falcon512PublicKeyB64: RECEIPT_KEYS.falcon.publicKeyB64,
    falcon512Fingerprint: RECEIPT_KEYS.falcon.fingerprint,
    mldsa65PublicKeyB64: RECEIPT_KEYS.mldsa.publicKeyB64,
    mldsa65Fingerprint: RECEIPT_KEYS.mldsa.fingerprint
  };
}

function signScanReportReceipt(report) {
  const canonical = utf8ToBytes(
    JSON.stringify({
      id: report.id,
      target: report.target,
      kind: report.kind,
      verdict: report.verdict,
      score: report.exposureScore,
      authorities: (report.authorities || []).map((a) => [a.role, a.address, a.class]),
      scannedAt: report.scannedAt
    })
  );
  const falconSig = signWithScheme({ schemeCode: 'falcon-512', secretKeyBytes: RECEIPT_KEYS.falcon.secretKeyBytes, messageBytes: canonical });
  const mldsaSig = signWithScheme({ schemeCode: 'ml-dsa-65', secretKeyBytes: RECEIPT_KEYS.mldsa.secretKeyBytes, messageBytes: canonical });
  return {
    digestSha256Hex: bytesToHex(sha256(canonical)),
    signedPayloadJson: bytesToBase64(canonical),
    falcon512SignatureB64: falconSig.signatureB64,
    falcon512PublicKeyB64: RECEIPT_KEYS.falcon.publicKeyB64,
    falcon512Fingerprint: RECEIPT_KEYS.falcon.fingerprint,
    mldsa65SignatureB64: mldsaSig.signatureB64,
    mldsa65PublicKeyB64: RECEIPT_KEYS.mldsa.publicKeyB64,
    mldsa65Fingerprint: RECEIPT_KEYS.mldsa.fingerprint
  };
}

// ── RPC ──────────────────────────────────────────────────────────────

async function jsonRpc(endpoints, method, params) {
  let lastError = null;
  for (const endpoint of endpoints) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal: controller.signal
      });
      clearTimeout(timer);
      if (!res.ok) {
        lastError = new Error(`HTTP ${res.status} from ${new URL(endpoint).host}`);
        continue;
      }
      const data = await res.json();
      if (data.error) {
        lastError = new Error(data.error.message || 'RPC error');
        continue;
      }
      return { ok: true, result: data.result, endpoint: new URL(endpoint).host };
    } catch (err) {
      lastError = err;
    }
  }
  return { ok: false, error: lastError ? lastError.message : 'All RPC endpoints unreachable' };
}

export const solanaRpc = (method, params) => jsonRpc(solanaEndpoints(), method, params);

// ── Classification ───────────────────────────────────────────────────

const CLASS_SCORE = { 'ed25519-key': 85, pda: 50, unverified: 60, none: 5 };

async function classifyAuthority(role, address) {
  if (!address) {
    return { role, address: null, class: 'none', detail: 'Not set. Nobody can use this authority, so there is no key to break.' };
  }
  const bytes = base58Decode(address);
  const onCurve = bytes.length === 32 && isOnEd25519Curve(bytes);
  const info = await solanaRpc('getAccountInfo', [address, { encoding: 'base64', dataSlice: { offset: 0, length: 0 } }]);
  const owner = info.ok ? info.result?.value?.owner || null : null;
  const ownerLabel = owner ? KNOWN_OWNERS[owner] || owner : null;
  if (onCurve) {
    return {
      role,
      address,
      class: 'ed25519-key',
      owner: ownerLabel,
      detail:
        'A single Ed25519 key. On Solana the address is the public key, so a quantum computer running Shor\u2019s algorithm could derive its private key and use this authority.'
    };
  }
  return {
    role,
    address,
    class: 'pda',
    owner: ownerLabel,
    detail:
      owner === VECTOR_PROGRAM_ID_B58
        ? 'Program-derived address owned by the Vector program: controlled by a post-quantum signature.'
        : 'Program-derived address (no private key). Control sits with whatever program and signers manage it, for example a multisig; those signers are usually Ed25519 keys.'
  };
}

function bandFor(score) {
  if (score <= 15) return 'LOW';
  if (score <= 45) return 'MODERATE';
  if (score <= 74) return 'HIGH';
  return 'CRITICAL';
}

function token2022ExtensionAuthorities(info) {
  const out = [];
  for (const ext of info?.extensions || []) {
    const state = ext.state || {};
    for (const [k, v] of Object.entries(state)) {
      if (/authority$/i.test(k) && typeof v === 'string') out.push([`${ext.extension}.${k}`, v]);
    }
  }
  return out;
}

async function scanSolanaAddress(target, decoded, base) {
  const onCurve = isOnEd25519Curve(decoded);
  const acct = await solanaRpc('getAccountInfo', [target, { encoding: 'jsonParsed' }]);

  if (!acct.ok) {
    return {
      ...base,
      chain: 'solana',
      kind: onCurve ? 'ed25519-address' : 'off-curve-address',
      label: 'Solana address (RPC unavailable)',
      onEd25519Curve: onCurve,
      verdict: 'UNVERIFIED',
      exposureScore: onCurve ? 80 : CLASS_SCORE.unverified,
      band: onCurve ? 'CRITICAL' : 'HIGH',
      rpcVerified: false,
      rpcError: acct.error,
      authorities: [],
      summary: `Could not read the account from Solana RPC (${acct.error}). The curve check is local and still valid: this address is ${onCurve ? 'an Ed25519 public key' : 'off the Ed25519 curve'}. Authorities were not checked, so this report does not certify anything.`
    };
  }

  const value = acct.result?.value || null;
  const owner = value?.owner || null;
  const parsed = value?.data?.parsed;
  const authorities = [];
  let kind;
  let label;
  let notes = [];

  if (!value) {
    kind = onCurve ? 'ed25519-wallet-empty' : 'off-curve-empty';
    label = onCurve ? 'Solana keypair address (no account yet)' : 'Off-curve address (no account)';
  } else if ((owner === TOKEN_PROGRAM || owner === TOKEN_2022_PROGRAM) && parsed?.type === 'mint') {
    kind = owner === TOKEN_2022_PROGRAM ? 'token-2022-mint' : 'spl-mint';
    label = target === NATIVE_MINT ? 'Wrapped SOL (native mint)' : `${KNOWN_OWNERS[owner]} mint`;
    authorities.push(await classifyAuthority('mintAuthority', parsed.info.mintAuthority || null));
    authorities.push(await classifyAuthority('freezeAuthority', parsed.info.freezeAuthority || null));
    for (const [role, addr] of token2022ExtensionAuthorities(parsed.info)) {
      authorities.push(await classifyAuthority(role, addr));
    }
    if (target === NATIVE_MINT) {
      notes.push('Wrapped SOL supply counts only SOL currently wrapped into SPL accounts. It is not the SOL market cap, and price sites that report one for the other disagree by orders of magnitude.');
    }
  } else if (value.executable && owner === UPGRADEABLE_LOADER) {
    kind = 'upgradeable-program';
    label = 'Upgradeable program';
    const programData = parsed?.info?.programData;
    if (programData) {
      // ProgramData layout: u32 tag, u64 slot, Option<Pubkey> authority at byte 12.
      const raw = await solanaRpc('getAccountInfo', [programData, { encoding: 'base64', dataSlice: { offset: 0, length: 45 } }]);
      const b64 = raw.ok ? raw.result?.value?.data?.[0] : null;
      if (b64) {
        const bytes = base64ToBytes(b64);
        authorities.push(await classifyAuthority('upgradeAuthority', bytes[12] === 1 ? base58Encode(bytes.slice(13, 45)) : null));
      } else {
        authorities.push({ role: 'upgradeAuthority', address: null, class: 'unverified', detail: 'ProgramData account could not be read.' });
      }
    }
  } else if (value.executable) {
    kind = 'immutable-program';
    label = `Program (${KNOWN_OWNERS[owner] || owner})`;
    notes.push('Loaded by a non-upgradeable loader: the code cannot be changed by any key.');
  } else if (owner === SYSTEM_PROGRAM) {
    kind = onCurve ? 'ed25519-wallet' : 'system-owned-pda';
    label = onCurve ? 'Solana wallet' : 'System-owned PDA (for example a multisig vault)';
  } else {
    kind = 'program-account';
    label = `Account owned by ${KNOWN_OWNERS[owner] || owner}`;
  }

  const scores = [];
  if (onCurve && (kind.startsWith('ed25519-wallet') || kind === 'program-account')) scores.push(80);
  for (const a of authorities) scores.push(CLASS_SCORE[a.class]);
  if (!scores.length) scores.push(onCurve ? 80 : 10);
  const exposureScore = Math.max(...scores);
  const worst = authorities.find((a) => a.class === 'ed25519-key');
  const verdict = authorities.some((a) => a.class === 'unverified')
    ? 'UNVERIFIED'
    : worst
    ? 'KEY_CONTROLLED'
    : authorities.some((a) => a.class === 'pda')
    ? 'PROGRAM_CONTROLLED'
    : onCurve && !authorities.length
    ? 'PUBLIC_KEY_EXPOSED'
    : 'NO_KEY_EXPOSURE';

  const lamports = value?.lamports ?? null;
  const summaryParts = [];
  if (kind.startsWith('ed25519-wallet')) {
    summaryParts.push(
      `This is a normal Solana wallet. Its address is its Ed25519 public key, visible since creation${lamports !== null ? ` (balance ${(lamports / 1e9).toFixed(4)} SOL)` : ''}. A large enough quantum computer could derive the private key from the address alone.`
    );
  } else if (authorities.length) {
    const keyRoles = authorities.filter((a) => a.class === 'ed25519-key').map((a) => a.role);
    const pdaRoles = authorities.filter((a) => a.class === 'pda').map((a) => a.role);
    const noneRoles = authorities.filter((a) => a.class === 'none').map((a) => a.role);
    if (keyRoles.length) summaryParts.push(`${keyRoles.join(', ')} ${keyRoles.length > 1 ? 'are single Ed25519 keys' : 'is a single Ed25519 key'}.`);
    if (pdaRoles.length) summaryParts.push(`${pdaRoles.join(', ')} ${pdaRoles.length > 1 ? 'are program-derived addresses' : 'is a program-derived address'} (multisig or program control).`);
    if (noneRoles.length) summaryParts.push(`${noneRoles.join(', ')}: not set.`);
  } else {
    summaryParts.push(
      onCurve
        ? `This address is an Ed25519 public key${owner ? ` (its account data belongs to ${KNOWN_OWNERS[owner] || owner})` : ''}. Whoever holds its private key can sign as it, and a quantum computer could derive that key from the address.`
        : 'This address is off the Ed25519 curve: no private key exists for it.'
    );
  }

  return {
    ...base,
    chain: 'solana',
    kind,
    label,
    onEd25519Curve: onCurve,
    owner,
    ownerLabel: owner ? KNOWN_OWNERS[owner] || null : null,
    lamports,
    verdict,
    exposureScore,
    band: bandFor(exposureScore),
    rpcVerified: true,
    rpcEndpoint: acct.endpoint,
    slot: acct.result?.context?.slot ?? null,
    authorities,
    notes,
    summary: summaryParts.join(' ')
  };
}

// ── EVM ──────────────────────────────────────────────────────────────

async function scanEvmAddress(target, base) {
  const nonceRes = await jsonRpc(evmEndpoints(), 'eth_getTransactionCount', [target, 'latest']);
  const nonce = nonceRes.ok ? parseInt(nonceRes.result, 16) : null;
  const exposed = nonce !== null && nonce > 0;
  const exposureScore = nonce === null ? CLASS_SCORE.unverified : exposed ? 75 : 30;
  return {
    ...base,
    chain: 'evm',
    kind: 'secp256k1-account',
    label: 'Ethereum address',
    verdict: nonce === null ? 'UNVERIFIED' : exposed ? 'PUBLIC_KEY_EXPOSED' : 'HASH_SHIELDED',
    exposureScore,
    band: bandFor(exposureScore),
    rpcVerified: nonceRes.ok,
    outboundTxCount: nonce,
    authorities: [],
    summary:
      nonce === null
        ? `Could not read the Ethereum nonce (${nonceRes.error}). Not certified.`
        : exposed
        ? `This address has sent ${nonce} transaction${nonce === 1 ? '' : 's'}, so its secp256k1 public key is recoverable from any of their signatures.`
        : 'This address has never sent a transaction. Its public key is still hidden behind Keccak-256 (unless it signed messages offchain).'
  };
}

// ── Bitcoin ──────────────────────────────────────────────────────────

function scanBitcoinAddress(target, base) {
  const isTaproot = target.startsWith('bc1p');
  const exposureScore = isTaproot ? 85 : 35;
  return {
    ...base,
    chain: 'bitcoin',
    kind: isTaproot ? 'btc-taproot' : 'btc-hashed',
    label: isTaproot ? 'Bitcoin Taproot address' : 'Bitcoin hashed address',
    verdict: isTaproot ? 'PUBLIC_KEY_EXPOSED' : 'HASH_SHIELDED_UNTIL_SPEND',
    exposureScore,
    band: bandFor(exposureScore),
    authorities: [],
    summary: isTaproot
      ? 'Taproot addresses contain the (tweaked) public key itself, so it is exposed from the moment the address exists.'
      : 'The public key stays behind HASH160 until coins from this address are spent. Reused addresses that already spent are exposed; this scan does not check spend history.'
  };
}

// ── TLS ──────────────────────────────────────────────────────────────

export async function probeDomainPqTls(domainInput) {
  const host = String(domainInput || '')
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .trim()
    .toLowerCase();

  if (!host || !host.includes('.') || host === 'localhost' || /^(\d+\.){3}\d+$/.test(host)) {
    throw new Error('Provide a valid public domain name (e.g. cloudflare.com)');
  }
  if (!TLS_PROBE_SUPPORTED) {
    return { ok: false, unsupported: true, host, error: `this server cannot choose TLS key-exchange groups; run \`node ntru.mjs tls ${host}\` locally` };
  }

  const pq = await tlsHandshake(host, 'X25519MLKEM768');
  const classical = await tlsHandshake(host, null);
  if (!classical.ok && !pq.ok) return { ok: false, host, error: classical.error };
  const main = classical.ok ? classical : pq;
  const pqHybrid = pq.ok;
  const exposureScore = pqHybrid ? 20 : main.protocol === 'TLSv1.3' ? 55 : 80;
  return {
    ok: true,
    host,
    protocol: main.protocol,
    cipherSuite: main.cipher,
    keyExchangeGroup: pqHybrid ? 'X25519MLKEM768 (accepted when offered alone)' : 'classical only (X25519MLKEM768 refused)',
    pqHybridNegotiated: pqHybrid,
    certificateIssuer: main.certIssuer,
    certificateValidTo: main.certValidTo,
    certificateKey: main.certKey,
    exposureScore,
    band: bandFor(exposureScore)
  };
}

export const TLS_PROBE_SUPPORTED = !(typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers');

async function tlsHandshake(host, group) {
  const tls = await import('node:tls');
  return new Promise((resolve) => {
    const opts = { host, port: 443, servername: host, rejectUnauthorized: false, timeout: 5000 };
    if (group) opts.ecdhCurve = group;
    let socket;
    try {
      socket = tls.connect(opts, () => {
        const cert = socket.getPeerCertificate() || {};
        const out = {
          ok: true,
          protocol: socket.getProtocol() || 'unknown',
          cipher: socket.getCipher()?.name || 'unknown',
          certIssuer: cert.issuer?.O || cert.issuer?.CN || null,
          certValidTo: cert.valid_to || null,
          certKey: cert.asn1Curve ? `EC ${cert.asn1Curve}` : cert.bits ? `RSA-${cert.bits}` : null
        };
        socket.destroy();
        resolve(out);
      });
    } catch (err) {
      resolve({ ok: false, error: err.message });
      return;
    }
    socket.on('error', (err) => {
      socket.destroy();
      resolve({ ok: false, error: err.code || err.message });
    });
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ ok: false, error: 'TLS handshake timed out' });
    });
  });
}

// ── Entry ────────────────────────────────────────────────────────────

export async function scanQuantumTarget(rawTarget) {
  const target = String(rawTarget || '').trim();
  if (!target) throw new Error('Target address or domain is required');
  if (target.length > 120) throw new Error('Target too long');

  const base = {
    id: 'scan_' + bytesToHex(sha256(utf8ToBytes(`${target}:${Date.now()}:${Math.random()}`))).slice(0, 12),
    target,
    scannedAt: new Date().toISOString()
  };

  let report;
  if (/^0x[a-fA-F0-9]{40}$/.test(target)) {
    report = await scanEvmAddress(target, base);
  } else if (/^(bc1p|bc1q|[13])[a-zA-HJ-NP-Z0-9]{25,62}$/.test(target)) {
    report = scanBitcoinAddress(target, base);
  } else {
    let decoded = null;
    if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(target)) {
      try {
        const b = base58Decode(target);
        if (b.length === 32) decoded = b;
      } catch {
        decoded = null;
      }
    }
    if (decoded) {
      report = await scanSolanaAddress(target, decoded, base);
    } else {
      const probe = await probeDomainPqTls(target);
      report = probe.ok
        ? {
            ...base,
            target: probe.host,
            chain: 'web-tls',
            kind: 'website-tls',
            label: probe.host,
            verdict: probe.pqHybridNegotiated ? 'PQ_HYBRID_TLS' : 'CLASSICAL_TLS',
            exposureScore: probe.exposureScore,
            band: probe.band,
            tlsDetails: probe,
            authorities: [],
            summary: probe.pqHybridNegotiated
              ? `${probe.host} accepts the post-quantum hybrid group X25519MLKEM768 over ${probe.protocol}. Traffic recorded today stays protected against later quantum decryption.`
              : `${probe.host} refused X25519MLKEM768 and only completed a classical ${probe.protocol} handshake. Traffic recorded today could be decrypted later by a quantum computer.`
          }
        : {
            ...base,
            chain: 'web-tls',
            kind: 'website-tls',
            label: probe.host || target,
            verdict: 'UNVERIFIED',
            exposureScore: CLASS_SCORE.unverified,
            band: 'HIGH',
            authorities: [],
            summary: probe.unsupported
              ? `Not checked: ${probe.error}.`
              : `TLS handshake to ${probe.host || target} failed (${probe.error}). Not certified.`
          };
    }
  }

  await initReceiptKeys();
  report.receipt = signScanReportReceipt(report);
  return report;
}
