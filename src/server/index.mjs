/**
 * NTRU Node server: the API from api.mjs plus static files from public/.
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { handleApi } from './api.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../../public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8'
};

function clientIp(req) {
  return String(req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
}

async function toRequest(req) {
  const chunks = [];
  if (req.method === 'POST') for await (const c of req) chunks.push(c);
  return new Request(new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`), {
    method: req.method,
    headers: Object.entries(req.headers).flatMap(([k, v]) => (Array.isArray(v) ? v.map((x) => [k, x]) : [[k, String(v)]])),
    body: chunks.length ? Buffer.concat(chunks) : undefined
  });
}

function serveStatic(pathname, res) {
  const cleanRoute = pathname === '/' ? '/index.html' : decodeURIComponent(pathname);
  for (const filePath of [path.join(PUBLIC_DIR, cleanRoute), path.join(PUBLIC_DIR, `${cleanRoute}.html`), path.join(PUBLIC_DIR, cleanRoute, 'index.html')]) {
    const resolved = path.resolve(filePath);
    if (resolved.startsWith(PUBLIC_DIR + path.sep) && fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
      const headers = { 'content-type': MIME_TYPES[path.extname(resolved)] || 'application/octet-stream' };
      if (path.basename(resolved) === 'ntru.mjs') headers['content-disposition'] = 'attachment; filename="ntru.mjs"';
      res.writeHead(200, headers);
      return fs.createReadStream(resolved).pipe(res);
    }
  }
  res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
  res.end('Not found');
}

export async function handleHttpRequest(req, res) {
  const pathname = new URL(req.url || '/', 'http://localhost').pathname;
  if (!pathname.startsWith('/api/')) return serveStatic(pathname, res);
  const out = await handleApi(await toRequest(req), { ip: clientIp(req) });
  res.writeHead(out.status, Object.fromEntries(out.headers));
  res.end(Buffer.from(await out.arrayBuffer()));
}

export function startServer(port = Number(process.env.PORT) || 4173, host = process.env.HOST || '127.0.0.1') {
  const server = http.createServer((req, res) => {
    handleHttpRequest(req, res).catch((err) => {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: err.message }));
    });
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
