// node scripts/airdrop.mjs <sol> <address>...   (RPC from AIRDROP_RPC, default devnet)
import web3 from '@solana/web3.js';
const { Connection, PublicKey, LAMPORTS_PER_SOL } = web3;
const [sol, ...addrs] = process.argv.slice(2);
const rpc = process.env.AIRDROP_RPC || 'https://api.devnet.solana.com';
const c = new Connection(rpc, 'confirmed');
const redact = (s) => String(s).replace(/api-key=[^&\s"]+/g, 'api-key=***');
for (const a of addrs) {
  const pk = new PublicKey(a);
  try {
    const sig = await c.requestAirdrop(pk, Number(sol) * LAMPORTS_PER_SOL);
    await c.confirmTransaction(sig);
    console.log(a, `+${sol} SOL`);
  } catch (e) {
    console.log(a, 'airdrop failed:', redact(e.message).slice(0, 160));
  }
  console.log(a, 'balance', (await c.getBalance(pk)) / LAMPORTS_PER_SOL);
}
process.exit(0);
