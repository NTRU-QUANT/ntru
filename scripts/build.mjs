/**
 * Builds public/: style.css, app.bundle.js (browser), ntru.mjs (standalone
 * CLI bundle), and the HTML pages. Also bundles the vendored Vector SDK for
 * the server.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';
import { buildVectorSdk } from './build-vector-sdk.mjs';
import { AGENTS, SCANNER, SEAL, SECURITY, VAULT, layout } from '../src/site/pages.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUBLIC = path.join(ROOT, 'public');
const SDK_TS_ENTRY = path.join(ROOT, 'packages/vector-sdk/ntru-entry.ts');

const EXTRA_CSS = `
input[type="number"], input[type="file"] { background: var(--bg-2); color: var(--fg-0); border: 1px solid var(--border); border-radius: 4px; padding: 10px 12px; font-family: var(--font-mono); font-size: 13px; flex: 1; min-width: 0; }
a.panel { display: block; transition: border-color .15s; }
a.panel:hover { border-color: var(--border-hi); }
.auth-list { display: grid; gap: 8px; margin-top: 14px; }
.auth-row { display: grid; grid-template-columns: 150px 1fr auto; gap: 12px; align-items: center; padding: 10px 12px; border: 1px solid var(--border); border-radius: 4px; background: var(--bg-2); }
.auth-row code { word-break: break-all; font-size: 12px; }
.auth-class { font-family: var(--font-mono); font-size: 11px; padding: 2px 8px; border-radius: 3px; white-space: nowrap; }
.auth-class.ed25519-key { background: var(--danger-soft); color: var(--danger); }
.auth-class.pda { background: var(--warn-soft); color: var(--warn); }
.auth-class.none { background: var(--safe-soft); color: var(--safe); }
.auth-class.unverified { background: var(--accent-soft); color: var(--accent); }
.status-ok { border-left: 3px solid var(--safe); }
.status-off { border-left: 3px solid var(--warn); }
@media (max-width: 720px) { .auth-row { grid-template-columns: 1fr; } }
`;

const sdkAlias = {
  name: 'vector-sdk-browser',
  setup(build) {
    build.onResolve({ filter: /vendor\/vector-sdk\.mjs$/ }, () => ({ path: SDK_TS_ENTRY }));
  }
};

export async function buildAll() {
  fs.mkdirSync(PUBLIC, { recursive: true });
  await buildVectorSdk();

  fs.writeFileSync(path.join(PUBLIC, 'style.css'), fs.readFileSync(path.join(ROOT, 'src/site/style.css'), 'utf8') + EXTRA_CSS);

  await esbuild.build({
    entryPoints: [path.join(ROOT, 'src/client/app.mjs')],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    target: ['es2022'],
    outfile: path.join(PUBLIC, 'app.bundle.js'),
    minify: true,
    plugins: [sdkAlias],
    define: { 'process.env.NODE_ENV': '"production"', global: 'globalThis' },
    logLevel: 'warning'
  });

  await esbuild.build({
    entryPoints: [path.join(ROOT, 'cli/ntru.mjs')],
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    outfile: path.join(PUBLIC, 'ntru.mjs'),
    minify: true,
    plugins: [sdkAlias],
    define: { __NTRU_API__: JSON.stringify(process.env.NTRU_PUBLIC_ORIGIN || 'http://127.0.0.1:4173') },
    banner: {
      js: "import { createRequire as __ntruCreateRequire } from 'node:module';\nconst require = __ntruCreateRequire(import.meta.url);"
    },
    logLevel: 'warning'
  });

  await esbuild.build({
    entryPoints: [path.join(ROOT, 'src/worker/worker.mjs')],
    bundle: true,
    format: 'esm',
    platform: 'browser',
    conditions: ['worker', 'browser'],
    target: 'es2022',
    outfile: path.join(ROOT, 'dist/worker.mjs'),
    minify: true,
    plugins: [sdkAlias],
    external: ['cloudflare:*', 'node:*'],
    define: { global: 'globalThis' },
    logLevel: 'warning'
  });

  fs.copyFileSync(path.join(ROOT, 'brand/logo-shiba.png'), path.join(PUBLIC, 'logo.png'));
  fs.writeFileSync(path.join(PUBLIC, '_headers'), '/ntru.mjs\n  Content-Disposition: attachment; filename="ntru.mjs"\n');

  const githubUrl = process.env.NTRU_GITHUB_URL || '';
  const tokenCa = (process.env.NTRU_TOKEN_CA ?? '3Fs47ryFtjdUmT7LMrohavUeDG9trzz8ec81BkDjpump').trim();
  if (tokenCa && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(tokenCa)) throw new Error(`NTRU_TOKEN_CA is not a Solana address: ${tokenCa}`);
  const pages = [
    { file: 'index.html', active: 'scan', title: 'NTRU · Which Solana keys could a quantum computer break?', body: SCANNER },
    { file: 'vault.html', active: 'vault', title: 'NTRU · Post-quantum SOL vault (Falcon-512 on Vector)', body: VAULT },
    { file: 'seal.html', active: 'seal', title: 'NTRU · Seal files to a Solana address, notarize on Solana', body: SEAL },
    { file: 'agents.html', active: 'agents', title: 'NTRU · MCP server and CLI', body: AGENTS },
    { file: 'security.html', active: 'security', title: 'NTRU · How it works', body: SECURITY }
  ];
  for (const stale of ['accounts.html', 'scanner.html', 'notary.html', 'cli.html']) {
    fs.rmSync(path.join(PUBLIC, stale), { force: true });
  }
  for (const p of pages) fs.writeFileSync(path.join(PUBLIC, p.file), layout({ ...p, githubUrl, tokenCa }));
  console.log(`Built ${pages.length} pages, style.css, app.bundle.js, ntru.mjs`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await buildAll();
}
