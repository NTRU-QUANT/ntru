/**
 * NTRU HTTP server: REST API for the browser app and CLI, the JSON-RPC MCP
 * endpoint, the Vector relayer, and static files.
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MCP_TOOLS,
  ensureBootstrapped,
  executeMcpToolCall,
  indexNtruBookTx,
  issueChallenge,
  keycardBindingMessage,
  leaderboard,
  publishKeycard,
  recordScan,
  recordVectorActivity,
  sessionFrom,
  store,
  verifyChallenge
} from './mcp-store.mjs';
import { getServerReceiptKeys, probeDomainPqTls, scanQuantumTarget, solanaRpc } from './solana-scanner.mjs';
import { relayInitialize, relaySubmit, vectorAccountState, vectorStatus } from './relayer.mjs';
import { buildNtruMemo } from './ntrubook.mjs';
import { PQ_SCHEME_CATALOG } from '../core/pq-crypto.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../../public');
const MAX_BODY = 256 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8'
};

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'content-type, authorization',
  'access-control-allow-methods': 'GET, POST, OPTIONS'
};

function sendJson(res, status, data) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', ...CORS });
  res.end(JSON.stringify(data, null, 2));
}

async function readJsonBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw new Error('Request body too large');
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  return raw.trim() ? JSON.parse(raw) : {};
}

function clientIp(req) {
  return String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
}

function publicOrigin(req) {
  if (process.env.NTRU_PUBLIC_ORIGIN) return process.env.NTRU_PUBLIC_ORIGIN.replace(/\/$/, '');
  const proto = req.headers['x-forwarded-proto'] || 'http';
  return `${proto}://${req.headers.host || 'localhost'}`;
}

async function handleMcp(req, res) {
  if (req.method === 'GET') {
    return sendJson(res, 200, {
      name: 'ntru-mcp',
      version: '0.2.0',
      transport: 'JSON-RPC 2.0 over HTTP POST',
      endpoint: `${publicOrigin(req)}/api/mcp`,
      publicTools: MCP_TOOLS.filter((t) => t.tier === 'public').map((t) => t.name),
      walletTools: MCP_TOOLS.filter((t) => t.tier === 'wallet').map((t) => t.name),
      serverReceiptKeys: getServerReceiptKeys()
    });
  }
  let rpc;
  try {
    rpc = await readJsonBody(req);
  } catch (err) {
    return sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } });
  }
  const { id = null, method, params = {} } = rpc;
  if (method === 'initialize') {
    return sendJson(res, 200, {
      jsonrpc: '2.0',
      id,
      result: { protocolVersion: '2025-06-18', serverInfo: { name: 'ntru-mcp', version: '0.2.0' }, capabilities: { tools: {} } }
    });
  }
  if (method === 'notifications/initialized') {
    res.writeHead(202, CORS);
    return res.end();
  }
  if (method === 'tools/list') {
    return sendJson(res, 200, {
      jsonrpc: '2.0',
      id,
      result: { tools: MCP_TOOLS.map(({ tier, ...t }) => ({ ...t, description: `[${tier}] ${t.description}` })) }
    });
  }
  if (method === 'tools/call') {
    try {
      const out = await executeMcpToolCall(params.name, params.arguments || {}, req.headers.authorization || '');
      return sendJson(res, 200, {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }], structuredContent: out }
      });
    } catch (err) {
      return sendJson(res, 200, {
        jsonrpc: '2.0',
        id,
        result: { content: [{ type: 'text', text: `Error: ${err.message}` }], isError: true }
      });
    }
  }
  return sendJson(res, 200, { jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported method: ${method}` } });
}

const routes = {
  'GET /api/state': async () => ({
    stats: store.stats,
    serverReceiptKeys: getServerReceiptKeys(),
    vector: await vectorStatus(),
    schemes: PQ_SCHEME_CATALOG,
    scans: store.scans.slice(0, 20),
    leaderboard: leaderboard('exposed'),
    ntruBook: store.ntruBook.slice(0, 30),
    vectorActivity: store.vectorActivity.slice(0, 20),
    keycardCount: Object.keys(store.keycards).length,
    tools: MCP_TOOLS.map((t) => ({ name: t.name, tier: t.tier, description: t.description }))
  }),
  'POST /api/scan': async (body) => recordScan(await scanQuantumTarget(body.target)),
  'POST /api/tls': async (body) => probeDomainPqTls(body.domain),
  'GET /api/vector/status': async () => vectorStatus(),
  'POST /api/vector/account': async (body) => vectorAccountState(body.scheme, body.publicKeyBase64),
  'POST /api/vector/initialize': async (body, req) => {
    const out = await relayInitialize(body, clientIp(req));
    if (out.signature) recordVectorActivity({ kind: 'initialize', scheme: body.scheme, vectorPda: out.account.vectorPda, signature: out.signature, explorer: out.explorer });
    return out;
  },
  'POST /api/vector/submit': async (body, req) => {
    const out = await relaySubmit(body, clientIp(req));
    recordVectorActivity({ kind: 'advance', vectorPda: out.vectorPdas[0] || null, memo: out.memo, signature: out.signature, explorer: out.explorer });
    return out;
  },
  'POST /api/auth/challenge': async (body) => issueChallenge(body.address),
  'POST /api/auth/verify': async (body) => verifyChallenge(body.address, body.message, body.signature),
  'POST /api/keycard/binding': async (body, req) => {
    const sess = sessionFrom(body, req.headers.authorization || '');
    return keycardBindingMessage(sess.address, body.keyCard);
  },
  'POST /api/keycard/publish': async (body, req) => {
    const sess = sessionFrom(body, req.headers.authorization || '');
    return publishKeycard(sess.address, body.keyCard, body.mldsaSignatureBase64);
  },
  'POST /api/keycard/lookup': async (body) => {
    const entry = store.keycards[String(body.address || '').trim()];
    if (!entry) throw new Error('No key card published for this address');
    return entry;
  },
  'POST /api/ntrubook/memo': async (body) => ({ memo: buildNtruMemo(body.kind, body.sha256Hex, body.fileName) }),
  'POST /api/ntrubook/index': async (body) => indexNtruBookTx(String(body.signature || '').trim()),
  'GET /api/solana/blockhash': async () => {
    const r = await solanaRpc('getLatestBlockhash', [{ commitment: 'confirmed' }]);
    if (!r.ok) throw new Error(r.error);
    return r.result.value;
  }
};

export async function handleHttpRequest(req, res) {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, CORS);
    return res.end();
  }
  const url = new URL(req.url || '/', 'http://localhost');
  const pathname = url.pathname;

  if (pathname === '/api/mcp') return handleMcp(req, res);

  const route = routes[`${req.method} ${pathname}`];
  if (route) {
    try {
      await ensureBootstrapped();
      const body = req.method === 'POST' ? await readJsonBody(req) : {};
      return sendJson(res, 200, await route(body, req));
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }
  if (pathname.startsWith('/api/')) return sendJson(res, 404, { error: 'Unknown endpoint' });

  const cleanRoute = pathname === '/' ? '/index.html' : decodeURIComponent(pathname);
  const candidates = [
    path.join(PUBLIC_DIR, cleanRoute),
    path.join(PUBLIC_DIR, `${cleanRoute}.html`),
    path.join(PUBLIC_DIR, cleanRoute, 'index.html')
  ];
  for (const filePath of candidates) {
    const resolved = path.resolve(filePath);
    if (resolved.startsWith(PUBLIC_DIR + path.sep) && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
      const ext = path.extname(resolved);
      const headers = { 'content-type': MIME_TYPES[ext] || 'application/octet-stream' };
      if (path.basename(resolved) === 'ntru.mjs') headers['content-disposition'] = 'attachment; filename="ntru.mjs"';
      res.writeHead(200, headers);
      return fs.createReadStream(resolved).pipe(res);
    }
  }
  res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
  res.end('Not found');
}

export function startServer(port = Number(process.env.PORT) || 4173, host = process.env.HOST || '127.0.0.1') {
  const server = http.createServer((req, res) => {
    handleHttpRequest(req, res).catch((err) => sendJson(res, 500, { error: err.message }));
  });
  return new Promise((resolve) => {
    server.listen(port, host, () => {
      console.log(`NTRU server listening on http://${host}:${port}`);
      resolve(server);
    });
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  startServer();
}
