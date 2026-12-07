/**
 * NTRU browser app. All post-quantum keys are generated and used in this
 * tab; the server only receives public keys, signatures and signed
 * instructions.
 */

import { Buffer } from 'buffer';
import { PublicKey as PublicKeyV1, Transaction, TransactionInstruction as InstructionV1 } from '@solana/web3.js';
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
  lockSeedWithPassphrase,
  openNtruEnvelope,
  randomBytes,
  sealNtruEnvelope,
  sha256,
  shortFingerprint,
  signWithScheme,
  unlockSeedWithPassphrase,
  utf8ToBytes,
  verifyDualDetachedSignature,
  verifyWithScheme
} from '../core/pq-crypto.mjs';
import { configureVectorProgram, serializeInstruction, signAdvance, signWithdraw, vectorAccountFor } from '../core/vector.mjs';

const MEMO_PROGRAM = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
const LS_SEED = 'ntru_root_seed_hex_v1';
const LS_VAULT = 'ntru_vault_key_v1';
const SS_SESSION = 'ntru_session_v1';

const $ = (id) => document.getElementById(id);
const esc = (s) =>
  String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
const short = (s, a = 6, b = 4) => (s && s.length > a + b + 1 ? `${s.slice(0, a)}…${s.slice(-b)}` : s || '');

let state = null;
let identity = null;
let walletAddress = null;

function toast(msg) {
  let t = $('ntru-toast');
  if (!t) {
    t = document.createElement('div');
    t.id = 'ntru-toast';
    t.className = 'toast';
    document.body.appendChild(t);
  }
  t.textContent = msg;
  t.classList.add('visible');
  clearTimeout(t._timer);
  t._timer = setTimeout(() => t.classList.remove('visible'), 3600);
}

async function api(path, body) {
  const res = await fetch(path, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.error) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function download(name, data, type = 'application/json') {
  const blob = data instanceof Blob ? data : new Blob([data], { type });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}

async function readFile(input) {
  const f = input?.files?.[0];
  if (!f) return null;
  return { name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) };
}

function busy(btn, label) {
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  return () => {
    btn.disabled = false;
    btn.textContent = old;
  };
}

// ── State ────────────────────────────────────────────────────────────

async function refreshState() {
  try {
    state = await api('/api/state');
  } catch {
    return;
  }
  configureVectorProgram(state.vector.programId);
  const s = state.stats;
  $('stat-scans').textContent = s.scans;
  $('stat-keycards').textContent = s.keycards;
  $('stat-ntrubook').textContent = s.ntruBookRecords;
  $('stat-vectortx').textContent = s.vectorTransactions;
  $('stat-vector').textContent = state.vector.deployed
    ? `${short(state.vector.programId, 6, 4)} live on ${state.vector.cluster}`
    : `not deployed on ${state.vector.cluster} yet`;
  renderScanFeed();
  renderVectorActivity();
  renderNtruBook();
}

// ── Wallet ───────────────────────────────────────────────────────────

function provider() {
  return window.phantom?.solana || window.solflare || window.backpack || window.solana || null;
}

async function connectWallet() {
  const p = provider();
  if (!p) throw new Error('No Solana wallet found. Install Phantom, Solflare or Backpack.');
  const r = await p.connect();
  walletAddress = (r?.publicKey || p.publicKey).toString();
  $('btn-wallet').textContent = short(walletAddress, 4, 4);
  const chip = $('chip-my-wallet');
  if (chip) {
    chip.hidden = false;
    chip.dataset.scanChip = walletAddress;
  }
  return walletAddress;
}

async function walletSession() {
  const addr = walletAddress || (await connectWallet());
  const saved = JSON.parse(sessionStorage.getItem(SS_SESSION) || 'null');
  if (saved && saved.address === addr && Date.parse(saved.expiresAt) > Date.now() + 60_000) return saved;
  const chal = await api('/api/auth/challenge', { address: addr });
  const signed = await provider().signMessage(utf8ToBytes(chal.message), 'utf8');
  const sigBytes = signed?.signature || signed;
  const sess = await api('/api/auth/verify', { address: addr, message: chal.message, signature: bytesToBase64(new Uint8Array(sigBytes)) });
  sessionStorage.setItem(SS_SESSION, JSON.stringify(sess));
  return sess;
}

async function sendMemoFromWallet(memo) {
  const addr = walletAddress || (await connectWallet());
  const { blockhash } = await api('/api/solana/blockhash');
  const payer = new PublicKeyV1(addr);
  const tx = new Transaction({ feePayer: payer, recentBlockhash: blockhash }).add(
    new InstructionV1({ programId: new PublicKeyV1(MEMO_PROGRAM), keys: [{ pubkey: payer, isSigner: true, isWritable: false }], data: Buffer.from(memo, 'utf8') })
  );
  const res = await provider().signAndSendTransaction(tx);
  return res.signature || res;
}

// ── Scanner ──────────────────────────────────────────────────────────

const bandClass = (b) => (b === 'LOW' ? 'band-low' : b === 'MODERATE' ? 'band-mod' : 'band-high');
const AUTH_LABEL = { 'ed25519-key': 'single Ed25519 key', pda: 'program-derived', none: 'not set', unverified: 'unverified' };

function renderReport(r, el) {
  const auth = (r.authorities || [])
    .map(
      (a) => `<div class="auth-row">
        <strong>${esc(a.role)}</strong>
        <div><code>${esc(a.address || '—')}</code><div class="dim-note">${esc(a.detail)}${a.owner ? ` Owner: ${esc(a.owner)}.` : ''}</div></div>
        <span class="auth-class ${esc(a.class)}">${esc(AUTH_LABEL[a.class] || a.class)}</span>
      </div>`
    )
    .join('');
  const notes = (r.notes || []).map((n) => `<p class="dim-note" style="margin-top:8px;">${esc(n)}</p>`).join('');
  const meta = [
    r.ownerLabel || r.owner ? `owner ${esc(r.ownerLabel || r.owner)}` : '',
    r.slot ? `slot ${r.slot}` : '',
    r.rpcEndpoint ? `via ${esc(r.rpcEndpoint)}` : '',
    r.lamports != null ? `${(r.lamports / 1e9).toFixed(4)} SOL` : '',
    r.outboundTxCount != null ? `${r.outboundTxCount} outbound txs` : ''
  ]
    .filter(Boolean)
    .join(' · ');
  el.innerHTML = `<div class="report-card">
    <div class="report-top">
      <div>
        <div class="report-kicker">${esc(r.chain.toUpperCase())} · ${esc(r.kind)} · ${esc(r.verdict)}</div>
        <h3 class="report-title">${esc(r.label)}</h3>
        <code class="report-target">${esc(r.target)}</code>
        ${meta ? `<div class="mono-dim" style="margin-top:6px;">${meta}</div>` : ''}
      </div>
      <div class="score-pill ${bandClass(r.band)}"><span class="score-num">${r.exposureScore}</span><span class="score-band">${esc(r.band)}</span></div>
    </div>
    <p class="report-summary">${esc(r.summary)}</p>
    ${auth ? `<div class="auth-list">${auth}</div>` : ''}
    ${notes}
    ${r.chain === 'solana' && (r.verdict === 'KEY_CONTROLLED' || r.verdict === 'PUBLIC_KEY_EXPOSED') ? `<p class="dim-note" style="margin-top:12px;">Move SOL behind a Falcon-512 key: <a href="/vault" style="text-decoration:underline;">open the PQ vault</a>.</p>` : ''}
    ${
      r.receipt
        ? `<div class="receipt-bar"><div>Receipt <code>${esc(r.receipt.digestSha256Hex.slice(0, 16))}…</code> · Falcon-512 key <code>${esc(r.receipt.falcon512Fingerprint)}</code></div>
           <button class="btn-sm" type="button" data-verify-receipt>Verify signatures here</button></div><div class="receipt-verify-out"></div>`
        : ''
    }
  </div>`;
  el.querySelector('[data-verify-receipt]')?.addEventListener('click', () => {
    const payload = base64ToBytes(r.receipt.signedPayloadJson);
    const f = verifyWithScheme({ schemeCode: 'falcon-512', publicKeyBytes: base64ToBytes(r.receipt.falcon512PublicKeyB64), messageBytes: payload, signatureBytes: base64ToBytes(r.receipt.falcon512SignatureB64) });
    const m = verifyWithScheme({ schemeCode: 'ml-dsa-65', publicKeyBytes: base64ToBytes(r.receipt.mldsa65PublicKeyB64), messageBytes: payload, signatureBytes: base64ToBytes(r.receipt.mldsa65SignatureB64) });
    el.querySelector('.receipt-verify-out').innerHTML = `<span class="badge-ok">Falcon-512 ${f.valid ? 'valid' : 'INVALID'} (${f.elapsedMs} ms)</span> <span class="badge-ok">ML-DSA-65 ${m.valid ? 'valid' : 'INVALID'} (${m.elapsedMs} ms)</span>`;
  });
}

async function runScan(target) {
  const out = $('scan-result-container');
  const input = $('scan-target-input');
  target = String(target ?? input.value).trim();
  if (!target) return;
  input.value = target;
  out.innerHTML = `<div class="loading-box">Reading <code>${esc(target)}</code> from chain…</div>`;
  try {
    renderReport(await api('/api/scan', { target }), out);
    refreshState();
  } catch (err) {
    out.innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
  }
}

let feedTab = 'recent';
function renderScanFeed() {
  const tb = $('public-scans-tbody');
  if (!tb || !state) return;
  const rows = feedTab === 'recent' ? state.scans : [...state.leaderboard].sort((a, b) => (feedTab === 'cleanest' ? a.exposureScore - b.exposureScore : b.exposureScore - a.exposureScore));
  tb.innerHTML =
    rows
      .slice(0, 12)
      .map(
        (s) => `<tr>
        <td><span class="score-chip ${bandClass(s.band)}">${s.exposureScore} · ${esc(s.band)}</span></td>
        <td><code>${esc(short(s.target, 10, 6))}</code></td>
        <td>${esc(s.label)}</td>
        <td><code>${esc(s.verdict)}</code></td>
        <td><button class="btn-xs" type="button" data-rescan="${esc(s.target)}">Rescan</button></td>
      </tr>`
      )
      .join('') || '<tr><td colspan="5" class="dim-note">No scans yet.</td></tr>';
  tb.querySelectorAll('[data-rescan]').forEach((b) => b.addEventListener('click', () => (runScan(b.dataset.rescan), scrollTo({ top: 0, behavior: 'smooth' }))));
}

function initScanner() {
  if (!$('scan-form')) return;
  $('scan-form').addEventListener('submit', (e) => (e.preventDefault(), runScan()));
  document.querySelectorAll('[data-scan-chip]').forEach((c) => c.addEventListener('click', () => runScan(c.dataset.scanChip)));
  $('chip-my-wallet')?.addEventListener('click', (e) => e.currentTarget.dataset.scanChip && runScan(e.currentTarget.dataset.scanChip));
  document.querySelectorAll('[data-lb-tab]').forEach((b) =>
    b.addEventListener('click', () => {
      feedTab = b.dataset.lbTab;
      document.querySelectorAll('[data-lb-tab]').forEach((x) => x.classList.toggle('active', x === b));
      renderScanFeed();
    })
  );
  const q = new URLSearchParams(location.search).get('scan');
  if (q) runScan(q);
}

// ── PQ Vault ─────────────────────────────────────────────────────────

function loadVaultKey() {
  try {
    const raw = JSON.parse(localStorage.getItem(LS_VAULT) || 'null');
    if (raw?.publicKeyB64 && raw?.secretKeyB64) return raw;
  } catch {}
  return null;
}

function saveVaultKey(k) {
  localStorage.setItem(LS_VAULT, JSON.stringify(k));
}

function newVaultKey() {
  const kp = generateSchemeKeypair('falcon-512');
  const k = { format: 'ntru-vault-key-v1', scheme: 'falcon-512', publicKeyB64: kp.publicKeyB64, secretKeyB64: bytesToBase64(kp.secretKeyBytes), createdAt: new Date().toISOString() };
  saveVaultKey(k);
  return k;
}

const vaultKeypair = (k) => ({ publicKey: base64ToBytes(k.publicKeyB64), secretKey: base64ToBytes(k.secretKeyB64) });

let vaultAccount = null;

function renderVaultKey(k) {
  const pk = base64ToBytes(k.publicKeyB64);
  const acc = vectorAccountFor('falcon-512', pk);
  $('vault-key-box').innerHTML = `
    <div><span class="kv-label">Public key fingerprint (897 B key)</span><code class="mono-val">${esc(shortFingerprint(pk))}</code></div>
    <div><span class="kv-label">Deposit address (system PDA, no private key exists)</span><code class="mono-val">${esc(acc.systemPda)}</code></div>
    <div><span class="kv-label">Vector account (PDA)</span><code class="mono-val">${esc(acc.vectorPda)}</code></div>
    <div><span class="kv-label">Created</span><code class="mono-val">${esc(k.createdAt)}</code></div>`;
}

async function refreshVaultAccount(k) {
  const box = $('vault-account-box');
  try {
    vaultAccount = await api('/api/vector/account', { scheme: 'falcon-512', publicKeyBase64: k.publicKeyB64 });
    box.innerHTML = `
      <div><span class="kv-label">Status on ${esc(vaultAccount.cluster)}</span><code class="mono-val">${vaultAccount.exists ? `initialized at slot ${esc(vaultAccount.state.createdSlot)}` : 'not created yet'}</code></div>
      <div><span class="kv-label">Vault balance (system PDA)</span><code class="mono-val">${vaultAccount.systemBalanceSol} SOL</code></div>
      <div><span class="kv-label">Current nonce</span><code class="mono-val">${vaultAccount.exists ? esc(vaultAccount.state.nonceHex) : '—'}</code></div>
      <div><span class="kv-label">Explorer</span><a class="mono-val" href="${esc(vaultAccount.explorer)}" target="_blank" rel="noopener" style="text-decoration:underline;">${esc(short(vaultAccount.vectorPda, 8, 6))}</a></div>`;
    $('btn-vault-init').hidden = vaultAccount.exists;
    const live = !!state?.vector?.deployed;
    for (const id of ['btn-vault-init', 'btn-vault-withdraw', 'btn-vault-ping']) {
      $(id).disabled = !live;
      $(id).title = live ? '' : 'Unlocks after the devnet deploy';
    }
  } catch (err) {
    box.innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
  }
}

function renderVectorStatus() {
  const box = $('vector-status-box');
  if (!box || !state) return;
  const v = state.vector;
  box.className = `panel ${v.deployed ? 'status-ok' : 'status-off'}`;
  box.innerHTML = v.deployed
    ? `<strong>Vector is live on ${esc(v.cluster)}</strong> · program <a href="${esc(v.programExplorer)}" target="_blank" rel="noopener" style="text-decoration:underline;"><code>${esc(v.programId)}</code></a> · relayer <code>${esc(short(v.relayer, 6, 4))}</code> (${v.relayerBalanceSol ?? '?'} SOL for fees)${v.cluster !== 'mainnet-beta' ? '<br><span class="dim-note">Devnet: SOL here has no value. Get some at faucet.solana.com and send it to your deposit address.</span>' : ''}`
    : `<strong>The Vector program is not deployed on ${esc(v.cluster)} yet.</strong> <span class="dim-note">Your key and addresses below are real and final for program <code>${esc(v.programId)}</code>; creating the account and signing transactions unlock once the program is live.</span>`;
  $('sec-cluster') && ($('sec-cluster').textContent = v.cluster);
}

function renderVectorActivity() {
  const tb = $('vector-activity-tbody');
  if (!tb || !state) return;
  tb.innerHTML =
    state.vectorActivity
      .map(
        (a) => `<tr><td>${esc(a.kind)}</td><td><code>${esc(short(a.vectorPda, 6, 4))}</code></td><td><code>${esc(a.memo || '')}</code></td>
        <td><a href="${esc(a.explorer)}" target="_blank" rel="noopener" style="text-decoration:underline;">${esc(short(a.signature, 6, 6))}</a></td></tr>`
      )
      .join('') || '<tr><td colspan="4" class="dim-note">No transactions yet.</td></tr>';
}

function txResult(sig, explorer, digestHex) {
  $('vault-tx-output').innerHTML = `<div class="envelope-opened"><span class="badge-ok">Confirmed</span>
    <div class="kv-grid" style="margin-top:8px;">
      <div><span class="kv-label">Signed digest ("vector:" || digest)</span><code class="mono-val">${esc(digestHex)}</code></div>
      <div><span class="kv-label">Transaction</span><a class="mono-val" href="${esc(explorer)}" target="_blank" rel="noopener" style="text-decoration:underline;">${esc(short(sig, 10, 8))}</a></div>
    </div></div>`;
}

function initVault() {
  if (!$('vault-key-box')) return;
  let key = loadVaultKey() || newVaultKey();
  const ready = () => {
    renderVectorStatus();
    renderVaultKey(key);
    refreshVaultAccount(key);
  };
  $('btn-vault-new').addEventListener('click', () => {
    if (!confirm('Replace this key? Export it first if the vault holds SOL; without it, that SOL cannot be moved.')) return;
    key = newVaultKey();
    ready();
  });
  $('btn-vault-export').addEventListener('click', () => download(`ntru-vault-${shortFingerprint(base64ToBytes(key.publicKeyB64)).slice(0, 8)}.json`, JSON.stringify(key)));
  $('vault-import').addEventListener('change', async (e) => {
    const f = await readFile(e.target);
    if (!f) return;
    try {
      const k = JSON.parse(new TextDecoder().decode(f.bytes));
      if (k.scheme !== 'falcon-512' || !k.publicKeyB64 || !k.secretKeyB64) throw new Error('Not an NTRU vault key file');
      key = k;
      saveVaultKey(k);
      ready();
      toast('Key imported');
    } catch (err) {
      toast(err.message);
    }
  });
  $('btn-vault-refresh').addEventListener('click', () => refreshVaultAccount(key));
  $('btn-vault-init').addEventListener('click', async (e) => {
    const done = busy(e.target, 'Creating…');
    try {
      const out = await api('/api/vector/initialize', { scheme: 'falcon-512', identityB64: key.publicKeyB64 });
      toast(out.alreadyInitialized ? 'Already created' : 'Account created');
      await refreshVaultAccount(key);
      refreshState();
    } catch (err) {
      toast(err.message);
    } finally {
      done();
    }
  });

  const submitSigned = async (btn, build) => {
    const done = busy(btn, 'Signing…');
    try {
      await refreshVaultAccount(key);
      if (!vaultAccount?.exists) throw new Error('Create the account first');
      const signed = build(hexToBytes(vaultAccount.state.nonceHex));
      btn.textContent = 'Sending…';
      const out = await api('/api/vector/submit', { instructions: signed.instructions.map(serializeInstruction) });
      txResult(out.signature, out.explorer, signed.digestHex);
      await refreshVaultAccount(key);
      refreshState();
    } catch (err) {
      $('vault-tx-output').innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    } finally {
      done();
    }
  };
  $('btn-vault-withdraw').addEventListener('click', (e) => {
    const to = $('vault-withdraw-to').value.trim();
    const sol = Number($('vault-withdraw-sol').value);
    if (!to || base58Decode(to).length !== 32) return toast('Enter a valid destination address');
    if (!(sol > 0)) return toast('Enter an amount');
    submitSigned(e.target, (nonce) =>
      signWithdraw({ schemeCode: 'falcon-512', keypair: vaultKeypair(key), nonce, toB58: to, lamports: Math.round(sol * 1e9), feePayerB58: state.vector.relayer })
    );
  });
  $('btn-vault-ping').addEventListener('click', (e) =>
    submitSigned(e.target, (nonce) =>
      signAdvance({ schemeCode: 'falcon-512', keypair: vaultKeypair(key), nonce, memoText: 'ntru:v1:advance:hello-from-falcon-512', feePayerB58: state.vector.relayer })
    )
  );
  ready();
}

// ── Identity, seal, sign, notarize ───────────────────────────────────

function loadIdentity() {
  let hex = localStorage.getItem(LS_SEED);
  if (!hex || hex.length !== 64) {
    hex = bytesToHex(randomBytes(32));
    localStorage.setItem(LS_SEED, hex);
  }
  identity = deriveRootIdentity(hexToBytes(hex));
}

function publicKeyCard() {
  const k = identity.keyCard;
  return {
    version: 'ntru-keycard-v1',
    fingerprint: k.fingerprint,
    xwingPublicKeyB64: k.xwingPublicKeyB64,
    falcon512PublicKeyB64: k.falcon512PublicKeyB64,
    mldsa65PublicKeyB64: k.mldsa65PublicKeyB64,
    slhDsaPublicKeyHex: k.slhDsaPublicKeyHex
  };
}

function renderIdentity() {
  const box = $('identity-box');
  if (!box) return;
  box.innerHTML = `
    <div><span class="kv-label">Fingerprint</span><code class="mono-val">${esc(identity.fingerprint)}</code></div>
    <div><span class="kv-label">Keys</span><code class="mono-val">X-Wing 1216 B · Falcon-512 897 B · ML-DSA-65 1952 B · SLH-DSA 32 B</code></div>`;
}

async function resolveRecipient(value) {
  const v = value.trim();
  if (!v) return { key: identity.keyCard.xwingPublicKeyB64, label: 'yourself' };
  if (v.length > 1000) return { key: v, label: `X-Wing key ${shortFingerprint(base64ToBytes(v))}` };
  const entry = await api('/api/keycard/lookup', { address: v });
  return { key: entry.keyCard.xwingPublicKeyB64, label: short(v, 6, 4) };
}

let lastSigned = null;

function initSeal() {
  if (!$('identity-box')) return;
  renderIdentity();

  $('btn-publish-keycard').addEventListener('click', async (e) => {
    const done = busy(e.target, 'Waiting for wallet…');
    try {
      const sess = await walletSession();
      const keyCard = publicKeyCard();
      const { message } = await api('/api/keycard/binding', { keyCard, sessionToken: sess.sessionToken });
      const sig = signWithScheme({ schemeCode: 'ml-dsa-65', secretKeyBytes: identity.secrets.mldsa65SecretKey, messageBytes: utf8ToBytes(message) });
      await api('/api/keycard/publish', { keyCard, mldsaSignatureBase64: sig.signatureB64, sessionToken: sess.sessionToken });
      $('keycard-output').innerHTML = `<div class="envelope-opened">Published. Anyone can now seal files to <code>${esc(sess.address)}</code>.</div>`;
      refreshState();
    } catch (err) {
      $('keycard-output').innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    } finally {
      done();
    }
  });

  $('btn-identity-export').addEventListener('click', () => {
    const pass = prompt('Choose a passphrase to encrypt the seed file (scrypt + AES-256-GCM):');
    if (!pass) return;
    const locked = lockSeedWithPassphrase(hexToBytes(localStorage.getItem(LS_SEED)), pass);
    download(`ntru-identity-${identity.fingerprint.slice(0, 8)}.json`, JSON.stringify({ format: 'ntru-seed-v1', fingerprint: identity.fingerprint, locked }));
  });
  $('identity-import').addEventListener('change', async (e) => {
    const f = await readFile(e.target);
    if (!f) return;
    try {
      const obj = JSON.parse(new TextDecoder().decode(f.bytes));
      const seed = unlockSeedWithPassphrase(obj.locked, prompt('Passphrase for this seed file:') || '');
      localStorage.setItem(LS_SEED, bytesToHex(seed));
      loadIdentity();
      renderIdentity();
      toast(`Identity ${identity.fingerprint.slice(0, 8)} loaded`);
    } catch {
      toast('Wrong passphrase or not a seed file');
    }
  });

  $('btn-seal').addEventListener('click', async (e) => {
    const done = busy(e.target, 'Sealing…');
    try {
      const file = await readFile($('seal-file'));
      const text = $('seal-plaintext').value;
      if (!file && !text) throw new Error('Write a message or choose a file');
      const recip = await resolveRecipient($('seal-recipient').value);
      const env = sealNtruEnvelope({
        plaintextBytes: file ? file.bytes : text,
        recipientXwingPubkeysB64: [recip.key],
        senderIdentity: identity,
        title: file ? `file:${file.name}` : 'message'
      });
      const json = JSON.stringify(env);
      const name = `${file ? file.name : 'message'}.ntru`;
      $('seal-output').innerHTML = `<div class="envelope-summary"><span class="badge-ok">Sealed for ${esc(recip.label)} in ${env.metrics.sealElapsedMs} ms</span>
        <div class="dim-note" style="margin-top:6px;">${env.metrics.plaintextBytes} B encrypted · 1120 B ML-KEM/X25519 ciphertext · signed with Falcon-512 and ML-DSA-65</div>
        <div class="chip-row" style="margin-top:8px;"><button class="btn-sm" type="button" id="btn-dl-ntru">Download ${esc(name)}</button></div></div>`;
      $('btn-dl-ntru').addEventListener('click', () => download(name, json));
    } catch (err) {
      $('seal-output').innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    } finally {
      done();
    }
  });

  $('btn-open').addEventListener('click', async () => {
    const out = $('open-output');
    try {
      const f = await readFile($('open-file'));
      if (!f) throw new Error('Choose a .ntru file');
      const env = JSON.parse(new TextDecoder().decode(f.bytes));
      const res = openNtruEnvelope({ envelope: env, recipientXwingSecretKey: identity.secrets.xwingSecretKey, recipientXwingPubkeyB64: identity.keyCard.xwingPublicKeyB64 });
      if (!res.ok) throw new Error(res.error);
      const isFile = String(res.header.title).startsWith('file:');
      out.innerHTML = `<div class="envelope-opened"><span class="badge-ok">Falcon-512 ✓ · ML-DSA-65 ✓ · from ${esc(res.senderFingerprint)}</span>
        ${isFile ? `<div class="chip-row" style="margin-top:8px;"><button class="btn-sm" type="button" id="btn-dl-opened">Save ${esc(res.header.title.slice(5))}</button></div>` : `<pre class="opened-plaintext">${esc(res.plaintextUtf8)}</pre>`}</div>`;
      if (isFile) $('btn-dl-opened').addEventListener('click', () => download(res.header.title.slice(5), new Blob([res.plaintextBytes])));
    } catch (err) {
      out.innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    }
  });

  $('btn-sign-file').addEventListener('click', async (e) => {
    const out = $('sign-output');
    const done = busy(e.target, 'Signing…');
    try {
      const f = await readFile($('sign-file'));
      if (!f) throw new Error('Choose a file');
      lastSigned = createDualDetachedSignature({ fileBytes: f.bytes, fileName: f.name, senderIdentity: identity });
      out.innerHTML = `<div class="envelope-summary"><span class="badge-ok">Signed in ${lastSigned.elapsedMs} ms (Falcon-512 + ML-DSA-65 + SLH-DSA)</span>
        <div class="kv-grid" style="margin-top:8px;"><div><span class="kv-label">SHA-256</span><code class="mono-val">${esc(lastSigned.sha256Hex)}</code></div></div>
        <div class="chip-row" style="margin-top:8px;"><button class="btn-sm" type="button" id="btn-dl-ntrus">Download ${esc(f.name)}.ntrus</button></div></div>`;
      $('btn-dl-ntrus').addEventListener('click', () => download(`${f.name}.ntrus`, JSON.stringify(lastSigned)));
    } catch (err) {
      out.innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    } finally {
      done();
    }
  });

  $('btn-verify-file').addEventListener('click', async () => {
    const out = $('sign-output');
    try {
      const f = await readFile($('sign-file'));
      const s = await readFile($('verify-sig-file'));
      if (!f || !s) throw new Error('Choose the file above and its .ntrus signature');
      const res = verifyDualDetachedSignature({ fileBytes: f.bytes, detachedSig: JSON.parse(new TextDecoder().decode(s.bytes)) });
      out.innerHTML = res.valid
        ? `<div class="envelope-opened"><span class="badge-ok">All three signatures valid · signer ${esc(res.signerFingerprint)}</span></div>`
        : `<div class="error-box">${esc(res.error || `Falcon ${res.falcon512Valid} · ML-DSA ${res.mldsa65Valid} · SLH-DSA ${res.slhDsaValid}`)}</div>`;
    } catch (err) {
      out.innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    }
  });

  $('btn-notarize').addEventListener('click', async (e) => {
    const out = $('sign-output');
    const done = busy(e.target, 'Waiting for wallet…');
    try {
      const f = await readFile($('sign-file'));
      if (!f) throw new Error('Choose the file to timestamp');
      const hash = bytesToHex(sha256(f.bytes));
      const { memo } = await api('/api/ntrubook/memo', { kind: 'notary', sha256Hex: hash, fileName: f.name });
      const sig = await sendMemoFromWallet(memo);
      e.target.textContent = 'Confirming…';
      let rec = null;
      for (let i = 0; i < 20 && !rec; i++) {
        await new Promise((r) => setTimeout(r, 2000));
        rec = await api('/api/ntrubook/index', { signature: sig }).catch(() => null);
      }
      out.innerHTML = rec
        ? `<div class="envelope-opened"><span class="badge-ok">Timestamped at slot ${rec.slot}</span> <a href="${esc(rec.explorer)}" target="_blank" rel="noopener" style="text-decoration:underline;">view on explorer</a></div>`
        : `<div class="error-box">Sent (${esc(short(sig, 8, 8))}) but not confirmed yet. It will appear in NtruBook once you index it again.</div>`;
      refreshState();
    } catch (err) {
      out.innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    } finally {
      done();
    }
  });

  $('ntrubook-search')?.addEventListener('input', renderNtruBook);
}

function renderNtruBook() {
  const tb = $('ntrubook-tbody');
  if (!tb || !state) return;
  const q = ($('ntrubook-search')?.value || '').trim().toLowerCase();
  const rows = state.ntruBook.filter((r) => !q || [r.sha256Hex, r.signer, r.signature, r.fileName].some((v) => v && v.toLowerCase().includes(q)));
  tb.innerHTML =
    rows
      .map(
        (r) => `<tr><td>${esc(r.kind)}</td><td><code>${esc(short(r.sha256Hex, 10, 6))}</code></td><td>${esc(r.fileName || '')}</td>
        <td><code>${esc(short(r.signer, 4, 4))}</code></td><td><code>${r.slot}</code></td>
        <td><a href="${esc(r.explorer)}" target="_blank" rel="noopener" style="text-decoration:underline;">${esc(short(r.signature, 6, 6))}</a></td></tr>`
      )
      .join('') || '<tr><td colspan="6" class="dim-note">No records yet.</td></tr>';
}

// ── MCP & CLI ────────────────────────────────────────────────────────

const MCP_SAMPLES = {
  scan_quantum_exposure: { target: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v' },
  check_pq_tls: { domain: 'cloudflare.com' },
  quantum_leaderboard: { mode: 'exposed' },
  pq_algorithm_reference: { scheme: 'falcon-512' },
  lookup_ntrubook: { query: '' },
  agent_auth_challenge: { address: 'YOUR_SOLANA_ADDRESS' }
};

function initAgents() {
  if (!$('mcp-config')) return;
  const origin = location.origin;
  $('mcp-config').textContent = JSON.stringify({ mcpServers: { ntru: { url: `${origin}/api/mcp` } } }, null, 2);
  $('cli-usage').textContent = [
    `curl -fsSLO ${origin}/ntru.mjs`,
    'node ntru.mjs scan EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    'node ntru.mjs tls cloudflare.com',
    'node ntru.mjs keygen                 # Falcon-512 vault key in ~/.ntru/vault.json',
    'node ntru.mjs vault                  # deposit address, balance, nonce',
    'node ntru.mjs init                   # create the Vector account (relayer pays)',
    'node ntru.mjs withdraw <to> <sol>    # sign with Falcon-512, relayer submits',
    'node ntru.mjs seal <file> --to <solana-address>',
    'node ntru.mjs open <file.ntru>',
    'node ntru.mjs sign <file>  |  node ntru.mjs verify <file> <file.ntrus>',
    `# API: ${origin} (override with --api <url> or NTRU_API)`
  ].join('\n');

  const fill = () => {
    const tools = state?.tools || [];
    $('mcp-tools-tbody').innerHTML = tools.map((t) => `<tr><td><code>${esc(t.name)}</code><div class="dim-note">${esc(t.description)}</div></td><td>${esc(t.tier)}</td></tr>`).join('');
    const sel = $('mcp-tool-select');
    if (!sel.options.length) {
      sel.innerHTML = tools.filter((t) => t.tier === 'public').map((t) => `<option value="${esc(t.name)}">${esc(t.name)}</option>`).join('');
      sel.addEventListener('change', () => ($('mcp-args-input').value = JSON.stringify(MCP_SAMPLES[sel.value] || {}, null, 2)));
      sel.dispatchEvent(new Event('change'));
    }
  };
  document.addEventListener('ntru:state', fill);

  $('btn-call-mcp').addEventListener('click', async () => {
    const out = $('mcp-response-output');
    try {
      out.textContent = 'POST /api/mcp …';
      const res = await fetch('/api/mcp', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: Date.now(), method: 'tools/call', params: { name: $('mcp-tool-select').value, arguments: JSON.parse($('mcp-args-input').value || '{}') } })
      });
      const data = await res.json();
      out.textContent = data.result?.isError ? data.result.content[0].text : JSON.stringify(data.result?.structuredContent ?? data, null, 2);
    } catch (err) {
      out.textContent = `Error: ${err.message}`;
    }
  });
}

// ── Benchmarks ───────────────────────────────────────────────────────

function initBenchmarks() {
  const btn = $('btn-run-benchmarks');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    const tb = $('bench-results-tbody');
    tb.innerHTML = '';
    const done = busy(btn, 'Running…');
    const msg = utf8ToBytes('ntru benchmark');
    for (const code of ['falcon-512', 'ml-dsa-44', 'ml-dsa-65', 'slh-dsa-sha2-128f']) {
      await new Promise((r) => setTimeout(r, 30));
      const spec = PQ_SCHEME_CATALOG[code];
      const kp = generateSchemeKeypair(code);
      const sig = signWithScheme({ schemeCode: code, secretKeyBytes: kp.secretKeyBytes, messageBytes: msg });
      const ver = verifyWithScheme({ schemeCode: code, publicKeyBytes: kp.publicKeyBytes, messageBytes: msg, signatureBytes: sig.signatureBytes });
      tb.insertAdjacentHTML(
        'beforeend',
        `<tr><td>${esc(spec.name)}<div class="mono-dim">${esc(spec.standard)}</div></td><td><code>${spec.publicKeyBytes} B</code></td><td><code>${sig.signatureBytes.length} B</code></td>
         <td><code>${kp.elapsedMs} ms</code></td><td><code>${sig.elapsedMs} ms</code></td><td><code>${ver.elapsedMs} ms ${ver.valid ? '✓' : '✗'}</code></td></tr>`
      );
    }
    done();
  });
}

// ── Boot ─────────────────────────────────────────────────────────────

async function boot() {
  loadIdentity();
  $('btn-wallet')?.addEventListener('click', () => connectWallet().catch((e) => toast(e.message)));
  provider()
    ?.connect?.({ onlyIfTrusted: true })
    .then((r) => {
      walletAddress = (r?.publicKey || provider().publicKey)?.toString() || null;
      if (walletAddress) {
        $('btn-wallet').textContent = short(walletAddress, 4, 4);
        const chip = $('chip-my-wallet');
        if (chip) (chip.hidden = false), (chip.dataset.scanChip = walletAddress);
      }
    })
    .catch(() => {});
  await refreshState();
  document.dispatchEvent(new Event('ntru:state'));
  document.querySelectorAll('[data-copy]').forEach((b) =>
    b.addEventListener('click', () => navigator.clipboard.writeText(b.dataset.copy).then(() => toast('Copied')))
  );
  initScanner();
  initVault();
  initSeal();
  initAgents();
  initBenchmarks();
  document.dispatchEvent(new Event('ntru:state'));
  setInterval(() => refreshState().then(() => document.dispatchEvent(new Event('ntru:state'))), 20_000);
}

boot();
