// Cloudflare entry: static files come from the ASSETS binding; every /api/*
// request goes to one Durable Object so scans, key cards and counters live in
// a single consistent store.
import { DurableObject } from 'cloudflare:workers';
import { handleApi } from '../server/api.mjs';
import { setPersistBackend } from '../server/persist.mjs';

// @solana/kit's browser build refuses WebCrypto unless this is set; Workers have no such flag.
globalThis.isSecureContext ??= true;

export class NtruApi extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    for (const [k, v] of Object.entries(env)) if (typeof v === 'string') process.env[k] = v;
    setPersistBackend({
      get: (name) => ctx.storage.get(name),
      put: (name, value) => ctx.storage.put(name, value)
    });
  }

  async fetch(request) {
    return (await handleApi(request, { ip: request.headers.get('cf-connecting-ip') || '' })) || new Response('Not found', { status: 404 });
  }
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname.startsWith('/api/')) return env.NTRU_API.get(env.NTRU_API.idFromName('main')).fetch(request);
    return env.ASSETS.fetch(request);
  }
};
