// Builds the /verify page's WebAssembly verifiers into OUT (the first argument): for each Barretenberg release a
// worker bundle (verifier.js) and the single-thread barretenberg.wasm.gz taken from that bb.js package, plus
// manifest.json with the SHA-256 of every file. bb.js embeds its WebAssembly as data: URLs, which the page's
// Content-Security-Policy does not allow to be fetched, so the bundle loads the file next to it instead.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const out = resolve(process.argv[2] || join(here, 'dist'));
const require = createRequire(import.meta.url);
// The exact release is the one package-lock.json pins (with its integrity hash); only the major version is fixed here,
// because it decides the proof format.
const RELEASES = {
  bb6: { npm: '@aztec-foundation/bb.js', major: '6' },
  bb5: { npm: '@aztec/bb.js', major: '5' },
};

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

// The data: URL modules of bb.js are replaced by empty strings; the worker loads barretenberg.wasm.gz from beside
// itself instead.
const noEmbeddedWasm = {
  name: 'no-embedded-wasm',
  setup(b) {
    b.onLoad({ filter: /fetch_code[\\/]browser[\\/]barretenberg(-threads)?\.js$/ }, () => ({ contents: 'export default "";', loader: 'js' }));
  },
};

rmSync(out, { recursive: true, force: true });
const manifest = { files: {} };
for (const [name, release] of Object.entries(RELEASES)) {
  const pkg = JSON.parse(readFileSync(join(here, 'node_modules', name, 'package.json'), 'utf8'));
  if (pkg.name !== release.npm || pkg.version.split('.')[0] !== release.major) {
    throw new Error(`${name}: expected ${release.npm}@${release.major}, found ${pkg.name}@${pkg.version}`);
  }
  const dir = join(out, name);
  mkdirSync(dir, { recursive: true });
  const embedded = readFileSync(join(here, 'node_modules', name, 'dest/browser/barretenberg_wasm/fetch_code/browser/barretenberg.js'), 'utf8');
  const match = embedded.match(/"data:application\/gzip;base64,([A-Za-z0-9+/=]+)"/);
  if (!match) throw new Error(`${name}: no embedded WebAssembly`);
  const wasm = Buffer.from(match[1], 'base64');
  writeFileSync(join(dir, 'barretenberg.wasm.gz'), wasm);
  await build({
    entryPoints: [join(here, 'worker.mjs')],
    bundle: true,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    minify: true,
    legalComments: 'eof',
    alias: { bb: name },
    // Node-only paths of bb.js and its dependencies are never reached in a browser worker.
    external: ['node:*', 'fs', 'path', 'os', 'url', 'worker_threads', 'child_process', 'crypto', 'net', 'module'],
    plugins: [noEmbeddedWasm],
    outfile: join(dir, 'verifier.js'),
    logLevel: 'warning',
  });
  for (const file of ['verifier.js', 'barretenberg.wasm.gz']) {
    manifest.files[`${name}/${file}`] = sha256(readFileSync(join(dir, file)));
  }
  manifest[name] = { npm: pkg.name, version: pkg.version, tag: `v${pkg.version}`, license: pkg.license };
}
writeFileSync(join(out, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
console.log(JSON.stringify(manifest));
