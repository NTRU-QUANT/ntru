/**
 * Thin NTRU layer over the vendored Blueshift Vector SDK.
 *
 * Every digest, PDA and instruction byte here comes from the SDK, which is
 * checked against the Rust program fixture in tests/vector-sdk.test.mjs.
 */

import * as V from '../vendor/vector-sdk.mjs';
import { bytesToBase64, base64ToBytes, bytesToHex, setVectorProgramId, utf8ToBytes } from './pq-crypto.mjs';

export const MEMO_PROGRAM_ID = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
export const NEVER_EXPIRES = 0xffff_ffff_ffff_ffffn;

export const LIVE_SCHEMES = {
  'falcon-512': V.FALCON512,
  'ml-dsa-44': V.MLDSA44
};

export const { PublicKey, TransactionInstruction } = V;

export function configureVectorProgram(programIdB58) {
  if (!programIdB58) return;
  V.setProgramId(programIdB58);
  setVectorProgramId(programIdB58);
}

export function currentVectorProgramId() {
  return V.PROGRAM_ID.toBase58();
}

function schemeFor(code) {
  const scheme = LIVE_SCHEMES[code];
  if (!scheme) throw new Error(`Live Vector flow supports ${Object.keys(LIVE_SCHEMES).join(', ')}; got ${code}`);
  return scheme;
}

export function vectorAccountFor(schemeCode, identity) {
  const scheme = schemeFor(schemeCode);
  const [vector, bump] = V.findVectorPda(scheme, identity);
  const [system, systemBump] = V.findSystemPda(vector);
  return {
    programId: currentVectorProgramId(),
    scheme: schemeCode,
    schemeId: scheme.id,
    vectorPda: vector.toBase58(),
    vectorBump: bump,
    systemPda: system.toBase58(),
    systemBump,
    accountLen: V.vectorAccountLen(scheme),
    signatureLen: scheme.signatureLen
  };
}

export function parseVectorAccount(dataBytes) {
  const acc = V.deserializeVectorAccount(dataBytes);
  return {
    nonceHex: bytesToHex(acc.nonce),
    seedHex: bytesToHex(acc.seed),
    createdSlot: acc.created?.toString?.() ?? String(acc.created),
    schemeId: acc.scheme,
    bump: acc.bump
  };
}

export function memoInstruction(text) {
  return new V.TransactionInstruction({
    programId: new V.PublicKey(MEMO_PROGRAM_ID),
    keys: [],
    data: utf8ToBytes(text)
  });
}

export function serializeInstruction(ix) {
  return {
    programId: ix.programId.toBase58(),
    keys: ix.keys.map((k) => ({ pubkey: k.pubkey.toBase58(), isSigner: k.isSigner, isWritable: k.isWritable })),
    dataB64: bytesToBase64(ix.data)
  };
}

export function deserializeInstruction(o) {
  return new V.TransactionInstruction({
    programId: new V.PublicKey(o.programId),
    keys: o.keys.map((k) => ({ pubkey: new V.PublicKey(k.pubkey), isSigner: !!k.isSigner, isWritable: !!k.isWritable })),
    data: base64ToBytes(o.dataB64)
  });
}

export function buildInitializeInstructions(schemeCode, payerB58, identity) {
  return V.createInitializeInstructions(new V.PublicKey(payerB58), schemeFor(schemeCode), identity);
}

/**
 * Sign an Advance whose digest commits to an optional memo placed after it.
 * The fee payer is part of the digest, so it must be the key that submits.
 */
export function signAdvance({ schemeCode, keypair, nonce, memoText, feePayerB58, validUntil = NEVER_EXPIRES }) {
  const scheme = schemeFor(schemeCode);
  const post = memoText ? [memoInstruction(memoText)] : [];
  const feePayer = new V.PublicKey(feePayerB58);
  const digest = V.advanceVectorDigest(scheme, nonce, keypair.publicKey, [], post, feePayer, validUntil);
  const advance =
    schemeCode === 'falcon-512'
      ? V.signAdvanceInstructionFalcon512(keypair, nonce, [], post, feePayer, validUntil)
      : V.signAdvanceInstructionMlDsa44(keypair, nonce, [], post, feePayer, validUntil);
  return { instructions: [advance, ...post], digestHex: bytesToHex(digest) };
}

const SYSTEM_PROGRAM_ID = '11111111111111111111111111111111';

function systemTransferInstruction(fromB58, toB58, lamports) {
  const data = new Uint8Array(12);
  const view = new DataView(data.buffer);
  view.setUint32(0, 2, true);
  view.setBigUint64(4, BigInt(lamports), true);
  return new V.TransactionInstruction({
    programId: new V.PublicKey(SYSTEM_PROGRAM_ID),
    keys: [
      { pubkey: new V.PublicKey(fromB58), isSigner: true, isWritable: true },
      { pubkey: new V.PublicKey(toB58), isSigner: false, isWritable: true }
    ],
    data
  });
}

/**
 * Sign an Advance plus a Passthrough that moves SOL out of the account's
 * system PDA. The digest commits to the destination and amount.
 */
export function signWithdraw({ schemeCode, keypair, nonce, toB58, lamports, feePayerB58, validUntil = NEVER_EXPIRES }) {
  const scheme = schemeFor(schemeCode);
  const { systemPda } = vectorAccountFor(schemeCode, keypair.publicKey);
  const transfer = systemTransferInstruction(systemPda, toB58, lamports);
  const passthrough = V.createSystemPassthroughInstruction(scheme, keypair.publicKey, [transfer]);
  const post = [passthrough, memoInstruction(`ntru:v1:withdraw:${lamports}`)];
  const feePayer = new V.PublicKey(feePayerB58);
  const digest = V.advanceVectorDigest(scheme, nonce, keypair.publicKey, [], post, feePayer, validUntil);
  const advance =
    schemeCode === 'falcon-512'
      ? V.signAdvanceInstructionFalcon512(keypair, nonce, [], post, feePayer, validUntil)
      : V.signAdvanceInstructionMlDsa44(keypair, nonce, [], post, feePayer, validUntil);
  return { instructions: [advance, ...post], digestHex: bytesToHex(digest) };
}

export function verifyAdvance({ schemeCode, identity, nonce, instructions, feePayerB58, slot }) {
  const res = V.verifyAdvanceTransaction({
    transaction: instructions,
    vectors: [{ scheme: schemeFor(schemeCode), identity, nonce }],
    feePayer: new V.PublicKey(feePayerB58),
    ...(slot !== undefined ? { slot: BigInt(slot) } : {})
  });
  return {
    ok: res.ok,
    signers: res.signers.map((s) => ({
      ok: s.ok,
      error: s.error ? String(s.error.message || s.error) : null,
      digestHex: s.digest ? bytesToHex(s.digest) : null
    }))
  };
}

export { V as vectorSdk };
