// Key/value persistence. Node uses JSON files in NTRU_DATA_DIR; the Cloudflare
// build swaps in Durable Object storage with setPersistBackend().

let backend = null;

export function setPersistBackend(b) {
  backend = b;
}

async function fileBackend() {
  const fs = await import('node:fs');
  const path = await import('node:path');
  const { fileURLToPath } = await import('node:url');
  const dir = process.env.NTRU_DATA_DIR || path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../data');
  fs.mkdirSync(dir, { recursive: true });
  return {
    async get(name) {
      try {
        return JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
      } catch {
        return undefined;
      }
    },
    async put(name, value) {
      const file = path.join(dir, name);
      fs.writeFileSync(file + '.tmp', JSON.stringify(value), { mode: 0o600 });
      fs.renameSync(file + '.tmp', file);
    }
  };
}

async function getBackend() {
  if (!backend) backend = await fileBackend();
  return backend;
}

export async function loadJson(name, fallback) {
  const v = await (await getBackend()).get(name);
  return v === undefined ? fallback : v;
}

export async function saveJson(name, value) {
  await (await getBackend()).put(name, value);
}

const timers = new Map();

export function saveJsonSoon(name, getValue, delayMs = 400) {
  clearTimeout(timers.get(name));
  timers.set(
    name,
    setTimeout(() => {
      timers.delete(name);
      saveJson(name, getValue()).catch(() => {});
    }, delayMs)
  );
}
