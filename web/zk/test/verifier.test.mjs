// Runs the built worker bundles (node build.mjs OUT, then OUT_DIR=OUT node --test test/) in Node's worker_threads
// with the few browser globals they use, against proofs bb.js itself made (fixture.json): a valid proof verifies,
// a changed public input or proof byte does not.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';

const here = dirname(fileURLToPath(import.meta.url));
const out = resolve(process.env.OUT_DIR || join(here, '..', 'dist'));
const fixture = JSON.parse(readFileSync(join(here, 'fixture.json'), 'utf8'));

const server = createServer((req, res) => {
  try {
    const body = readFileSync(join(out, decodeURIComponent(new URL(req.url, 'http://x').pathname)));
    res.writeHead(200);
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${server.address().port}`;
test.after(() => server.close());

const shim = (bundle, location) => `
const { parentPort } = require('node:worker_threads');
globalThis.self = globalThis;
globalThis.location = new URL(${JSON.stringify(location)});
globalThis.crossOriginIsolated = false;
self.postMessage = (m) => parentPort.postMessage(m);
parentPort.on('message', (data) => self.onmessage({ data, origin: '' }));
require(${JSON.stringify(bundle)});
`;

function run(name, proofs) {
  return new Promise((resolvePromise, reject) => {
    const worker = new Worker(shim(join(out, name, 'verifier.js'), `${base}/${name}/verifier.js`), { eval: true });
    const results = [];
    worker.on('message', (m) => {
      if (m.type === 'result') results.push(m);
      else {
        worker.terminate();
        if (m.type === 'error') reject(new Error(m.message));
        else resolvePromise(results);
      }
    });
    worker.on('error', reject);
    worker.postMessage({ proofs });
  });
}

function flip(b64, byte) {
  const bytes = Buffer.from(b64, 'base64url');
  bytes[byte] ^= 1;
  return bytes.toString('base64url');
}

for (const name of ['bb6', 'bb5']) {
  test(`${name}: a valid proof verifies and a changed one does not`, async () => {
    const p = fixture[name];
    const results = await run(name, [
      p,
      { ...p, publicInputs: flip(p.publicInputs, 31) },
      { ...p, proof: flip(p.proof, 100) },
      { ...p, proof: p.proof.slice(0, -4) },
    ]);
    assert.deepEqual(results.map((r) => r.verified), [true, false, false, false]);
    assert.match(results[0].vkSha256, /^[0-9a-f]{64}$/);
  });
}
