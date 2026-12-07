import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const DEFAULT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../data');

export function dataDir() {
  const dir = process.env.NTRU_DATA_DIR || DEFAULT_DIR;
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function loadJson(name, fallback) {
  try {
    return JSON.parse(fs.readFileSync(path.join(dataDir(), name), 'utf8'));
  } catch {
    return fallback;
  }
}

const timers = new Map();

export function saveJsonSoon(name, getValue, delayMs = 400) {
  clearTimeout(timers.get(name));
  timers.set(
    name,
    setTimeout(() => {
      timers.delete(name);
      const file = path.join(dataDir(), name);
      const tmp = file + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify(getValue()));
      fs.renameSync(tmp, file);
    }, delayMs)
  );
}
