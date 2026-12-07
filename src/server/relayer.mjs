/**
 * Vector relayer: pays fees for Vector transactions that users sign with a
 * post-quantum key in their browser or CLI. The relayer key never signs for
 * anything but the fee (and Initialize rent), so submitted instructions are
 * refused if they reference it anywhere else.
 */

import { Connection, Keypair, PublicKey, createV1Transaction } from '../vendor/vector-sdk.mjs';
import {
  MEMO_PROGRAM_ID,
  buildInitializeInstructions,
  configureVectorProgram,
  currentVectorProgramId,
  deserializeInstruction,
  parseVectorAccount,
  serializeInstruction,
  vectorAccountFor,
  LIVE_SCHEMES
} from '../core/vector.mjs';
import { base64ToBytes } from '../core/pq-crypto.mjs';
import { loadJson, saveJson } from './persist.mjs';

let CLUSTER = 'devnet';
let connection = null;

// Env is read on first use: Workers populate process.env per isolate, not at import.
function setup() {
  if (connection) return;
  CLUSTER = process.env.NTRU_VECTOR_CLUSTER || 'devnet';
  const rpc =
    process.env.NTRU_VECTOR_RPC ||
    (CLUSTER === 'mainnet-beta' ? process.env.SOL_RPC_URL || 'https://api.mainnet-beta.solana.com' : 'https://api.devnet.solana.com');
  configureVectorProgram(process.env.NTRU_VECTOR_PROGRAM_ID || null);
  connection = new Connection(rpc, 'confirmed');
}

let relayerPromise = null;

function relayerKeypair() {
  setup();
  if (!relayerPromise) {
    relayerPromise = (async () => {
      const fromEnv = process.env.NTRU_RELAYER_SECRET;
      if (fromEnv) return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fromEnv)));
      const saved = await loadJson('relayer-keypair.json', null);
      if (saved) return Keypair.fromSecretKey(Uint8Array.from(saved));
      const kp = await Keypair.generate();
      await saveJson('relayer-keypair.json', Array.from(kp.secretKey));
      return kp;
    })();
  }
  return relayerPromise;
}

const rate = new Map();
function rateLimit(key, perHour) {
  const now = Date.now();
  const list = (rate.get(key) || []).filter((t) => now - t < 3600_000);
  if (list.length >= perHour) throw new Error('Rate limit reached for this IP; try again later');
  list.push(now);
  rate.set(key, list);
}

export function explorerTx(sig) {
  return `https://explorer.solana.com/tx/${sig}${CLUSTER === 'mainnet-beta' ? '' : `?cluster=${CLUSTER}`}`;
}

export function explorerAddress(addr) {
  return `https://explorer.solana.com/address/${addr}${CLUSTER === 'mainnet-beta' ? '' : `?cluster=${CLUSTER}`}`;
}

let statusCache = { at: 0, value: null };

export async function vectorStatus() {
  if (Date.now() - statusCache.at < 15_000 && statusCache.value) return statusCache.value;
  const kp = await relayerKeypair();
  const programId = currentVectorProgramId();
  let deployed = false;
  let balance = null;
  let error = null;
  try {
    const info = await connection.getAccountInfo(new PublicKey(programId));
    deployed = !!info?.executable;
    balance = Number(await connection.getBalance(kp.publicKey)) / 1e9;
  } catch (err) {
    error = err.message;
  }
  const value = {
    cluster: CLUSTER,
    programId,
    deployed,
    relayer: kp.publicKey.toBase58(),
    relayerBalanceSol: balance,
    programExplorer: explorerAddress(programId),
    error
  };
  statusCache = { at: Date.now(), value };
  return value;
}

export async function vectorAccountState(schemeCode, identityB64) {
  setup();
  const identity = base64ToBytes(identityB64);
  const meta = vectorAccountFor(schemeCode, identity);
  const info = await connection.getAccountInfo(new PublicKey(meta.vectorPda));
  const systemBal = Number(await connection.getBalance(new PublicKey(meta.systemPda))) / 1e9;
  return {
    ...meta,
    cluster: CLUSTER,
    exists: !!info,
    state: info ? parseVectorAccount(info.data) : null,
    lamports: info ? Number(info.lamports) : 0,
    systemBalanceSol: systemBal,
    explorer: explorerAddress(meta.vectorPda)
  };
}

async function sendV1(instructions) {
  const kp = await relayerKeypair();
  const { blockhash } = await connection.getLatestBlockhash();
  const tx = createV1Transaction({ feePayer: kp.publicKey, instructions, recentBlockhash: blockhash });
  await tx.sign([kp]);
  const sig = await connection.sendTransaction(tx);
  const { value } = await connection.confirmTransaction(sig, 'confirmed');
  if (value.err) throw new Error(`Transaction ${sig} failed: ${JSON.stringify(value.err)}`);
  return sig;
}

async function requireDeployed() {
  const st = await vectorStatus();
  if (!st.deployed) {
    throw new Error(`Vector program ${st.programId} is not deployed on ${st.cluster} yet`);
  }
  return st;
}

export async function relayInitialize({ scheme, identityB64 }, ip) {
  if (!LIVE_SCHEMES[scheme]) throw new Error('Unsupported scheme');
  await requireDeployed();
  rateLimit(`init:${ip}`, 3);
  const kp = await relayerKeypair();
  const identity = base64ToBytes(identityB64);
  const existing = await vectorAccountState(scheme, identityB64);
  if (existing.exists) return { alreadyInitialized: true, account: existing };
  const ixs = buildInitializeInstructions(scheme, kp.publicKey.toBase58(), identity);
  const signature = await sendV1(ixs);
  return { signature, explorer: explorerTx(signature), account: await vectorAccountState(scheme, identityB64) };
}

export async function relaySubmit({ instructions }, ip) {
  await requireDeployed();
  rateLimit(`submit:${ip}`, 30);
  if (!Array.isArray(instructions) || !instructions.length || instructions.length > 4) {
    throw new Error('Expected 1 to 4 instructions');
  }
  const kp = await relayerKeypair();
  const relayer = kp.publicKey.toBase58();
  const programId = currentVectorProgramId();
  const ixs = instructions.map(deserializeInstruction);
  let vectorPdas = null;
  let memo = null;
  for (const ix of ixs) {
    const pid = ix.programId.toBase58();
    if (pid === programId) {
      const disc = ix.data[0];
      if (disc !== 0 && disc !== 1) throw new Error('Only Advance and Passthrough are relayed');
      if (disc === 0 && !vectorPdas) vectorPdas = ix.keys.slice(0, -1).map((k) => k.pubkey.toBase58());
    } else if (pid === MEMO_PROGRAM_ID) {
      memo = new TextDecoder().decode(ix.data).slice(0, 120);
    } else {
      throw new Error(`Program ${pid} is not relayed`);
    }
    if (ix.keys.some((k) => k.pubkey.toBase58() === relayer)) {
      throw new Error('Instructions may not reference the relayer account');
    }
  }
  if (!vectorPdas) throw new Error('A Vector Advance instruction is required');
  const signature = await sendV1(ixs);
  return { signature, explorer: explorerTx(signature), vectorPdas, memo };
}

export { serializeInstruction };
