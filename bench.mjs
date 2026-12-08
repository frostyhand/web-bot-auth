// Engine overhead on a Web Bot Auth-shaped request. "noop" crypto isolates
// parsing, canonicalisation and policy; "ed25519" adds real WebCrypto.
import { ENGINES, sign, verify } from "./engines.mjs";
import { signers, verifiers } from "./keys.mjs";

const NOW = 1735689600;
const base = {
  kind: "request", method: "GET", url: "https://example.com/path/to/resource?a=1",
  fields: [
    ["User-Agent", "Mozilla/5.0 ExampleBot"], ["Accept", "text/html"], ["Accept-Encoding", "gzip, br"],
    ["Signature-Agent", 'sig1="https://signature-agent.test"'],
  ],
};
const components = ["@authority", { name: "signature-agent", params: [["key", "sig1"]] }];
const params = [["created", NOW], ["expires", NOW + 60], ["keyid", "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U"],
  ["alg", "ed25519"], ["nonce", "x".repeat(88)], ["tag", "web-bot-auth"]];
const noop = { sign: () => new Uint8Array(64), verify: () => true };

async function time(fn, n) {
  for (let i = 0; i < 500; i++) await fn();
  const t = performance.now();
  for (let i = 0; i < n; i++) await fn();
  return ((performance.now() - t) * 1000) / n; // µs per op
}

const N = Number(process.argv[2] ?? 20000);
for (const mode of ["noop", "ed25519"]) {
  const signFn = mode === "noop" ? noop.sign : signers.ed25519;
  const verifyFn = mode === "noop" ? noop.verify : verifiers.ed25519;
  for (const engine of ENGINES) {
    const s = await sign(engine, base, { label: "sig1", components, params, alg: "ed25519", signFn });
    if (!s.ok) throw new Error(s.message);
    const signed = { ...base, fields: [...base.fields, ["Signature-Input", s.signatureInput], ["Signature", s.signature]] };
    const signUs = await time(() => sign(engine, base, { label: "sig1", components, params, alg: "ed25519", signFn }), N);
    const verifyUs = await time(async () => {
      const r = await verify(engine, signed, { label: "sig1", alg: "ed25519", verifyFn, now: NOW + 1 });
      if (!r.ok) throw new Error(r.message);
    }, N);
    console.log(`${mode.padEnd(8)} ${engine}  sign ${signUs.toFixed(1).padStart(6)} µs   verify ${verifyUs.toFixed(1).padStart(6)} µs`);
  }
}
