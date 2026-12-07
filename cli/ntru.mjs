#!/usr/bin/env node
/**
 * ntru.mjs: NTRU command line. Keys stay in ~/.ntru (mode 600); the API only
 * receives public keys, signatures and signed instructions.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  PQ_SCHEME_CATALOG,
  base58Decode,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  createDualDetachedSignature,
  deriveRootIdentity,
  generateSchemeKeypair,
  hexToBytes,
  openNtruEnvelope,
  randomBytes,
  sealNtruEnvelope,
  shortFingerprint,
  signWithScheme,
  utf8ToBytes,
  verifyDualDetachedSignature,
  verifyWithScheme
} from '../src/core/pq-crypto.mjs';
import { configureVectorProgram, serializeInstruction, signAdvance, signWithdraw, vectorAccountFor } from '../src/core/vector.mjs';
import { probeDomainPqTls } from '../src/server/solana-scanner.mjs';

const DEFAULT_API = typeof __NTRU_API__ !== 'undefined' ? __NTRU_API__ : 'http://127.0.0.1:4173';
const HOME = process.env.NTRU_HOME || path.join(os.homedir(), '.ntru');
const VAULT_FILE = path.join(HOME, 'vault.json');
const ID_FILE = path.join(HOME, 'identity.json');

const argv = process.argv.slice(2);
const flag = (name) => {
  const i = argv.indexOf(`--${name}`);
  if (i === -1) return null;
  const v = argv[i + 1];
  argv.splice(i, 2);
  return v;
};
const API = (flag('api') || process.env.NTRU_API || DEFAULT_API).replace(/\/$/, '');
const TO = flag('to');
const FORCE = argv.includes('--force') ? (argv.splice(argv.indexOf('--force'), 1), true) : false;
const [cmd, ...args] = argv;

async function api(p, body) {
  const res = await fetch(API + p, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.error) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function writePrivate(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, data, { mode: 0o600 });
}

function loadVault() {
  if (!fs.existsSync(VAULT_FILE)) throw new Error('No vault key. Run: node ntru.mjs keygen');
  const k = JSON.parse(fs.readFileSync(VAULT_FILE, 'utf8'));
  return { ...k, keypair: { publicKey: base64ToBytes(k.publicKeyB64), secretKey: base64ToBytes(k.secretKeyB64) } };
}

function loadIdentity() {
  if (!fs.existsSync(ID_FILE)) writePrivate(ID_FILE, JSON.stringify({ seedHex: bytesToHex(randomBytes(32)) }));
  return deriveRootIdentity(hexToBytes(JSON.parse(fs.readFileSync(ID_FILE, 'utf8')).seedHex));
}

async function vectorStatus() {
  const st = await api('/api/vector/status');
  configureVectorProgram(st.programId);
  return st;
}

async function submit(build) {
  const st = await vectorStatus();
  const v = loadVault();
  const acc = await api('/api/vector/account', { scheme: 'falcon-512', publicKeyBase64: v.publicKeyB64 });
  if (!acc.exists) throw new Error('Account not created yet. Run: node ntru.mjs init');
  const signed = build(v.keypair, hexToBytes(acc.state.nonceHex), st.relayer);
  const out = await api('/api/vector/submit', { instructions: signed.instructions.map(serializeInstruction) });
  console.log(`signed digest  ${signed.digestHex}\ntransaction    ${out.explorer}`);
}

const commands = {
  async scan([target]) {
    if (!target) throw new Error('usage: scan <address|mint|program|0x…|bc1…|domain>');
    const r = await api('/api/scan', { target });
    console.log(`${r.label}\n${r.target}\nverdict ${r.verdict} · score ${r.exposureScore} (${r.band})\n\n${r.summary}`);
    for (const a of r.authorities || []) console.log(`  ${a.role.padEnd(18)} ${String(a.address || '-').padEnd(44)} ${a.class}`);
    for (const n of r.notes || []) console.log(`\nnote: ${n}`);
  },
  async tls([domain]) {
    const r = await probeDomainPqTls(domain);
    console.log(r.ok ? `${r.host}: ${r.pqHybridNegotiated ? 'accepts X25519MLKEM768' : 'classical only'} (${r.protocol})` : `${domain}: ${r.error}`);
  },
  async keygen() {
    if (fs.existsSync(VAULT_FILE) && !FORCE) throw new Error(`${VAULT_FILE} exists. Back it up, then pass --force to replace it.`);
    const kp = generateSchemeKeypair('falcon-512');
    writePrivate(VAULT_FILE, JSON.stringify({ format: 'ntru-vault-key-v1', scheme: 'falcon-512', publicKeyB64: kp.publicKeyB64, secretKeyB64: bytesToBase64(kp.secretKeyBytes), createdAt: new Date().toISOString() }));
    console.log(`Falcon-512 key written to ${VAULT_FILE} (fingerprint ${kp.fingerprint}). Back this file up.`);
  },
  async vault() {
    const st = await vectorStatus();
    const v = loadVault();
    const local = vectorAccountFor('falcon-512', v.keypair.publicKey);
    console.log(`program        ${st.programId} (${st.deployed ? 'live' : 'NOT deployed'} on ${st.cluster})\ndeposit to     ${local.systemPda}\nvector account ${local.vectorPda}`);
    if (!st.deployed) return;
    const acc = await api('/api/vector/account', { scheme: 'falcon-512', publicKeyBase64: v.publicKeyB64 });
    console.log(`created        ${acc.exists ? `yes, slot ${acc.state.createdSlot}` : 'no (run: init)'}\nbalance        ${acc.systemBalanceSol} SOL\nnonce          ${acc.exists ? acc.state.nonceHex : '-'}`);
  },
  async init() {
    await vectorStatus();
    const v = loadVault();
    const out = await api('/api/vector/initialize', { scheme: 'falcon-512', identityB64: v.publicKeyB64 });
    console.log(out.alreadyInitialized ? 'Already created.' : `Created: ${out.explorer}`);
  },
  async withdraw([to, sol]) {
    if (!to || base58Decode(to).length !== 32 || !(Number(sol) > 0)) throw new Error('usage: withdraw <destination> <amount-in-SOL>');
    await submit((keypair, nonce, relayer) => signWithdraw({ schemeCode: 'falcon-512', keypair, nonce, toB58: to, lamports: Math.round(Number(sol) * 1e9), feePayerB58: relayer }));
  },
  async ping([memo]) {
    await submit((keypair, nonce, relayer) => signAdvance({ schemeCode: 'falcon-512', keypair, nonce, memoText: memo || 'ntru:v1:advance:cli', feePayerB58: relayer }));
  },
  async seal([file]) {
    if (!file) throw new Error('usage: seal <file> [--to <solana-address>]');
    const id = loadIdentity();
    const key = TO ? (await api('/api/keycard/lookup', { address: TO })).keyCard.xwingPublicKeyB64 : id.keyCard.xwingPublicKeyB64;
    const env = sealNtruEnvelope({ plaintextBytes: new Uint8Array(fs.readFileSync(file)), recipientXwingPubkeysB64: [key], senderIdentity: id, title: `file:${path.basename(file)}` });
    fs.writeFileSync(`${file}.ntru`, JSON.stringify(env));
    console.log(`${file}.ntru sealed for ${TO || 'yourself'}`);
  },
  async open([file]) {
    const id = loadIdentity();
    const res = openNtruEnvelope({ envelope: JSON.parse(fs.readFileSync(file, 'utf8')), recipientXwingSecretKey: id.secrets.xwingSecretKey, recipientXwingPubkeyB64: id.keyCard.xwingPublicKeyB64 });
    if (!res.ok) throw new Error(res.error);
    const name = String(res.header.title).startsWith('file:') ? res.header.title.slice(5) : 'message.txt';
    const out = fs.existsSync(name) ? `${name}.opened` : name;
    fs.writeFileSync(out, res.plaintextBytes);
    console.log(`signatures valid (sender ${res.senderFingerprint}); wrote ${out}`);
  },
  async sign([file]) {
    const sig = createDualDetachedSignature({ fileBytes: new Uint8Array(fs.readFileSync(file)), fileName: path.basename(file), senderIdentity: loadIdentity() });
    fs.writeFileSync(`${file}.ntrus`, JSON.stringify(sig));
    console.log(`${file}.ntrus (sha256 ${sig.sha256Hex})`);
  },
  async verify([file, sigFile]) {
    const res = verifyDualDetachedSignature({ fileBytes: new Uint8Array(fs.readFileSync(file)), detachedSig: JSON.parse(fs.readFileSync(sigFile, 'utf8')) });
    console.log(res.valid ? `valid · signer ${res.signerFingerprint}` : `INVALID: ${res.error || JSON.stringify(res)}`);
    if (!res.valid) process.exitCode = 1;
  },
  async bench() {
    const msg = utf8ToBytes('ntru benchmark');
    for (const code of ['falcon-512', 'ml-dsa-44', 'ml-dsa-65', 'slh-dsa-sha2-128f']) {
      const kp = generateSchemeKeypair(code);
      const s = signWithScheme({ schemeCode: code, secretKeyBytes: kp.secretKeyBytes, messageBytes: msg });
      const v = verifyWithScheme({ schemeCode: code, publicKeyBytes: kp.publicKeyBytes, messageBytes: msg, signatureBytes: s.signatureBytes });
      console.log(`${PQ_SCHEME_CATALOG[code].name.padEnd(36)} keygen ${String(kp.elapsedMs).padStart(8)} ms  sign ${String(s.elapsedMs).padStart(8)} ms  verify ${String(v.elapsedMs).padStart(7)} ms  ${v.valid ? 'ok' : 'FAIL'}`);
    }
  },
  async whoami() {
    const id = loadIdentity();
    console.log(`identity ${id.fingerprint} (${ID_FILE})`);
    if (fs.existsSync(VAULT_FILE)) console.log(`vault key ${shortFingerprint(loadVault().keypair.publicKey)} (${VAULT_FILE})`);
  }
};

const HELP = `ntru.mjs (API ${API})

  scan <target>            exposure scan: Solana address/mint/program, 0x, bc1, domain
  tls <domain>             does the domain accept X25519MLKEM768? (runs locally)
  keygen [--force]         Falcon-512 vault key -> ~/.ntru/vault.json
  vault                    deposit address, balance, nonce
  init                     create the Vector account (relayer pays rent)
  withdraw <to> <sol>      move SOL out, signed with Falcon-512
  ping [memo]              signed Advance with a memo
  seal <file> [--to addr]  X-Wing encrypt to a published key card (or yourself)
  open <file.ntru>         decrypt with ~/.ntru/identity.json
  sign <file>              Falcon-512 + ML-DSA-65 + SLH-DSA detached signature
  verify <file> <.ntrus>   check a detached signature
  bench                    time the algorithms on this machine
  whoami                   show local key fingerprints

  --api <url> or NTRU_API to use another server`;

const run = commands[cmd];
if (!run) {
  console.log(HELP);
} else {
  run(args).catch((err) => {
    console.error(`error: ${err.message}`);
    process.exitCode = 1;
  });
}
