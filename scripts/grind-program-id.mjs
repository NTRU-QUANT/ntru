// Grind an Ed25519 keypair whose base58 address starts with a prefix, in
// Solana CLI keypair format. Usage: node scripts/grind-program-id.mjs ntru out.json
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { generateKeyPairSync } from 'node:crypto';
import os from 'node:os';
import fs from 'node:fs';
import bs58 from 'bs58';

if (isMainThread) {
  const [prefix = 'ntru', out = 'program-keypair.json'] = process.argv.slice(2);
  const n = Math.max(1, os.cpus().length - 1);
  const started = Date.now();
  let tries = 0;
  const workers = [];
  for (let i = 0; i < n; i++) {
    const w = new Worker(new URL(import.meta.url), { workerData: { prefix } });
    w.on('message', (m) => {
      if (m.tries) tries += m.tries;
      if (m.found) {
        fs.writeFileSync(out, JSON.stringify(m.secret), { mode: 0o600 });
        console.log(`found ${m.address} after ~${tries} tries in ${((Date.now() - started) / 1000).toFixed(0)}s -> ${out}`);
        workers.forEach((x) => x.terminate());
      }
    });
    workers.push(w);
  }
} else {
  const { prefix } = workerData;
  let count = 0;
  for (;;) {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(12);
    count++;
    const address = bs58.encode(pub);
    if (address.startsWith(prefix)) {
      const seed = privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(16);
      parentPort.postMessage({ found: true, address, secret: [...seed, ...pub], tries: count });
      break;
    }
    if (count % 20000 === 0) {
      parentPort.postMessage({ tries: 20000 });
    }
  }
}
