// UltraHonk verification in the browser with Barretenberg's own WebAssembly build (bb.js). The page sends the
// proofs the server checked; this worker repeats only the cryptographic check of each proof against its key and
// public inputs. Built once per Barretenberg release ("bb" is aliased to bb.js 6.0.0 or 5.0.0 by build.mjs).
import { BackendType, BarretenbergSync } from 'bb';

// Verification needs only [1]_1 and the trusted-setup point [x]_2 of the Aztec ceremony, as the native verifier
// installs them (native/zkpdf-prover cpp/bridge.cpp zkpdf_bb_init_verifier): no CRS download.
const G1_ONE = (() => {
  const b = new Uint8Array(64);
  b[31] = 1;
  b[63] = 2;
  return b;
})();
// bn254_g2.dat of native/assets.json (SHA-256 01797bfc4de5a96f0e516a9ea4537d18786dc30cb991aca4274c95822b69c32f).
const G2_HEX =
  '0118c4d5b837bcc2bc89b5b398b5974e9f5944073b32078b7e231fec938883b0260e01b251f6f1c7e7ff4e580791dee8ea51d87a358e038b4efe30fac09383c1' +
  '22febda3c0c0632a56475b4214e5615e11e6dd3f96e6cea2854a87d4dacc5e5504fc6369f7110fe3d25156c1bb9a72859cf2a04641f99ba4ee413c80da6a5fe4';
const G2 = Uint8Array.from(G2_HEX.match(/../g), (h) => parseInt(h, 16));
// The settings of the native bridges: zero-knowledge UltraHonk with the Poseidon2 transcript.
const SETTINGS = { ipaAccumulation: false, oracleHashType: 'poseidon2', disableZk: false, optimizedSolidityVerifier: false };

let api;

async function backend(wasmPath) {
  if (!api) {
    api = await BarretenbergSync.new({ backend: BackendType.Wasm, wasmPath });
    api.srsInitSrs({ pointsBuf: G1_ONE, numPoints: 1, g2Point: G2 });
  }
  return api;
}

function base64url(s) {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}

function fields(bytes) {
  if (bytes.length % 32) throw new Error('field_size');
  const out = [];
  for (let i = 0; i < bytes.length; i += 32) out.push(bytes.subarray(i, i + 32));
  return out;
}

async function sha256(bytes) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(d, (x) => x.toString(16).padStart(2, '0')).join('');
}

self.onmessage = async (event) => {
  // A dedicated worker hears only the page that started it, whose messages carry an empty origin; anything else is
  // ignored. The WebAssembly comes from beside this script, never from a path in a message.
  if (event.origin !== '' && event.origin !== self.location.origin) return;
  const { proofs } = event.data;
  const wasmPath = new URL('barretenberg.wasm.gz', self.location.href).href;
  let bb;
  try {
    bb = await backend(wasmPath);
  } catch (e) {
    self.postMessage({ type: 'error', message: String((e && e.message) || e) });
    return;
  }
  for (let i = 0; i < proofs.length; i++) {
    const p = proofs[i];
    const started = performance.now();
    let verified = false;
    let error = null;
    let vkSha256 = null;
    try {
      const vk = base64url(p.vk);
      vkSha256 = await sha256(vk);
      const response = bb.circuitVerify({
        verificationKey: vk,
        publicInputs: fields(base64url(p.publicInputs)),
        proof: fields(base64url(p.proof)),
        settings: SETTINGS,
      });
      verified = response.verified === true;
    } catch (e) {
      error = String((e && e.message) || e);
    }
    self.postMessage({ type: 'result', index: i, verified, error, vkSha256, ms: Math.round(performance.now() - started) });
  }
  self.postMessage({ type: 'done' });
};
