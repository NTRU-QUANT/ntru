/**
 * NTRU API on web-standard Request/Response: REST routes for the browser app
 * and CLI, the JSON-RPC MCP endpoint, and the Vector relayer. Shared by the
 * Node server (index.mjs) and the Cloudflare Durable Object (worker/).
 */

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

const MAX_BODY = 256 * 1024;

export const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'content-type, authorization',
  'access-control-allow-methods': 'GET, POST, OPTIONS'
};

function json(status, data) {
  return new Response(JSON.stringify(data, null, 2), { status, headers: { 'content-type': 'application/json; charset=utf-8', ...CORS } });
}

async function readJsonBody(request) {
  const raw = await request.text();
  if (raw.length > MAX_BODY) throw new Error('Request body too large');
  return raw.trim() ? JSON.parse(raw) : {};
}

function publicOrigin(request) {
  if (process.env.NTRU_PUBLIC_ORIGIN) return process.env.NTRU_PUBLIC_ORIGIN.replace(/\/$/, '');
  return new URL(request.url).origin;
}

async function handleMcp(request) {
  const auth = request.headers.get('authorization') || '';
  if (request.method === 'GET') {
    await ensureBootstrapped();
    return json(200, {
      name: 'ntru-mcp',
      version: '0.2.0',
      transport: 'JSON-RPC 2.0 over HTTP POST',
      endpoint: `${publicOrigin(request)}/api/mcp`,
      publicTools: MCP_TOOLS.filter((t) => t.tier === 'public').map((t) => t.name),
      walletTools: MCP_TOOLS.filter((t) => t.tier === 'wallet').map((t) => t.name),
      serverReceiptKeys: getServerReceiptKeys()
    });
  }
  let rpc;
  try {
    rpc = await readJsonBody(request);
  } catch (err) {
    return json(400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } });
  }
  const { id = null, method, params = {} } = rpc;
  if (method === 'initialize') {
    return json(200, {
      jsonrpc: '2.0',
      id,
      result: { protocolVersion: '2025-06-18', serverInfo: { name: 'ntru-mcp', version: '0.2.0' }, capabilities: { tools: {} } }
    });
  }
  if (method === 'notifications/initialized') return new Response(null, { status: 202, headers: CORS });
  if (method === 'tools/list') {
    return json(200, { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS.map(({ tier, ...t }) => ({ ...t, description: `[${tier}] ${t.description}` })) } });
  }
  if (method === 'tools/call') {
    try {
      const out = await executeMcpToolCall(params.name, params.arguments || {}, auth);
      return json(200, { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }], structuredContent: out } });
    } catch (err) {
      return json(200, { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: `Error: ${err.message}` }], isError: true } });
    }
  }
  return json(200, { jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported method: ${method}` } });
}

const routes = {
  'GET /api/state': async () => ({
    stats: store.stats,
    serverReceiptKeys: getServerReceiptKeys(),
    vector: await vectorStatus(),
    schemes: PQ_SCHEME_CATALOG,
    scans: store.scans.filter((s, i, all) => all.findIndex((x) => x.target === s.target) === i).slice(0, 20),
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
  'POST /api/vector/initialize': async (body, ctx) => {
    const out = await relayInitialize(body, ctx.ip);
    if (out.signature) recordVectorActivity({ kind: 'initialize', scheme: body.scheme, vectorPda: out.account.vectorPda, signature: out.signature, explorer: out.explorer });
    return out;
  },
  'POST /api/vector/submit': async (body, ctx) => {
    const out = await relaySubmit(body, ctx.ip);
    recordVectorActivity({ kind: 'advance', vectorPda: out.vectorPdas[0] || null, memo: out.memo, signature: out.signature, explorer: out.explorer });
    return out;
  },
  'POST /api/auth/challenge': async (body) => issueChallenge(body.address),
  'POST /api/auth/verify': async (body) => verifyChallenge(body.address, body.message, body.signature),
  'POST /api/keycard/binding': async (body, ctx) => keycardBindingMessage(sessionFrom(body, ctx.auth).address, body.keyCard),
  'POST /api/keycard/publish': async (body, ctx) => publishKeycard(sessionFrom(body, ctx.auth).address, body.keyCard, body.mldsaSignatureBase64),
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

/** Returns a Response for /api/* paths, or null for anything else. */
export async function handleApi(request, { ip = '' } = {}) {
  const { pathname } = new URL(request.url);
  if (!pathname.startsWith('/api/')) return null;
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  if (pathname === '/api/mcp') return handleMcp(request);
  const route = routes[`${request.method} ${pathname}`];
  if (!route) return json(404, { error: 'Unknown endpoint' });
  try {
    await ensureBootstrapped();
    const body = request.method === 'POST' ? await readJsonBody(request) : {};
    return json(200, await route(body, { ip, auth: request.headers.get('authorization') || '' }));
  } catch (err) {
    return json(400, { error: err.message });
  }
}
