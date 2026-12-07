import { build } from 'esbuild';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export async function buildVectorSdk() {
  await build({
    entryPoints: [path.join(root, 'packages/vector-sdk/ntru-entry.ts')],
    outfile: path.join(root, 'src/vendor/vector-sdk.mjs'),
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    logLevel: 'warning',
    banner: {
      js:
        '// Bundled from packages/vector-sdk (Blueshift Vector SDK, MIT, blueshift-gg/vector@4b31a5d). Do not edit.\n' +
        "import { createRequire as __ntruCreateRequire } from 'node:module';\n" +
        'const require = __ntruCreateRequire(import.meta.url);'
    }
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  await buildVectorSdk();
  console.log('built src/vendor/vector-sdk.mjs');
}
