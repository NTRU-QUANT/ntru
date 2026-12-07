/**
 * NtruBook: an index of NTRU memos that users write to Solana themselves.
 *
 * Memo format (SPL Memo program, signed by the user's wallet):
 *   ntru:v1:notary:<sha256 hex>[:<file name>]
 *   ntru:v1:keycard:<sha256 hex of the published key card JSON>
 *
 * The server never writes these records. It only reads a confirmed
 * transaction by signature and indexes the memo it contains.
 */

import { solanaRpc } from './solana-scanner.mjs';

export const MEMO_PROGRAMS = new Set([
  'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr',
  'Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo'
]);

const MEMO_RE = /^ntru:v1:(notary|keycard):([0-9a-f]{64})(?::(.{1,80}))?$/;

export function buildNtruMemo(kind, sha256Hex, name) {
  const clean = name ? String(name).replace(/[^\w.\- ]/g, '').slice(0, 80) : '';
  const memo = `ntru:v1:${kind}:${sha256Hex.toLowerCase()}${clean ? ':' + clean : ''}`;
  if (!MEMO_RE.test(memo)) throw new Error('Invalid NtruBook memo');
  return memo;
}

export async function readNtruMemoTx(signature) {
  if (!/^[1-9A-HJ-NP-Za-km-z]{64,90}$/.test(signature)) throw new Error('Invalid transaction signature');
  const res = await solanaRpc('getTransaction', [
    signature,
    { encoding: 'jsonParsed', commitment: 'confirmed', maxSupportedTransactionVersion: 0 }
  ]);
  if (!res.ok) throw new Error(`RPC error: ${res.error}`);
  const tx = res.result;
  if (!tx) throw new Error('Transaction not found yet (wait for confirmation and retry)');
  if (tx.meta?.err) throw new Error('Transaction failed onchain');

  const keys = tx.transaction.message.accountKeys || [];
  const signer = keys.find((k) => k.signer)?.pubkey || null;
  const memos = (tx.transaction.message.instructions || [])
    .filter((ix) => MEMO_PROGRAMS.has(ix.programId))
    .map((ix) => (typeof ix.parsed === 'string' ? ix.parsed : null))
    .filter(Boolean);

  for (const memo of memos) {
    const m = memo.match(MEMO_RE);
    if (!m) continue;
    return {
      id: signature,
      signature,
      kind: m[1],
      sha256Hex: m[2],
      fileName: m[3] || null,
      signer,
      slot: tx.slot,
      blockTime: tx.blockTime ? new Date(tx.blockTime * 1000).toISOString() : null,
      cluster: 'mainnet-beta',
      explorer: `https://explorer.solana.com/tx/${signature}`,
      memo
    };
  }
  throw new Error('No ntru:v1 memo found in this transaction');
}
