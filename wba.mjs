// Web Bot Auth vectors published in cloudflare/web-bot-auth (test_data) through
// both engines, with plain WebCrypto verifiers built from each vector's JWK.
import { existsSync, readFileSync } from "node:fs";
import { ENGINES, verify } from "./engines.mjs";

const DATA = process.env.WBA_DATA
  ? new URL(`file://${process.env.WBA_DATA.replace(/\/?$/, "/")}`)
  : new URL("../web-bot-auth/packages/web-bot-auth/test/test_data/", import.meta.url);
const load = (f) => (existsSync(new URL(f, DATA)) ? JSON.parse(readFileSync(new URL(f, DATA))) : []);
const subtle = globalThis.crypto.subtle;

async function verifierFor(jwk) {
  const pub = { ...jwk };
  for (const k of ["d", "p", "q", "dp", "dq", "qi", "priv"]) delete pub[k];
  if (jwk.kty === "OKP") {
    const key = await subtle.importKey("jwk", pub, "Ed25519", false, ["verify"]);
    return ["ed25519", (d, s) => subtle.verify("Ed25519", key, s, d)];
  }
  if (jwk.kty === "RSA") {
    delete pub.alg;
    const key = await subtle.importKey("jwk", pub, { name: "RSA-PSS", hash: "SHA-512" }, false, ["verify"]);
    return ["rsa-pss-sha512", (d, s) => subtle.verify({ name: "RSA-PSS", saltLength: 64 }, key, s, d)];
  }
  if (jwk.kty === "AKP") {
    const key = await subtle.importKey("jwk", pub, { name: "ML-DSA-44" }, false, ["verify"]);
    return ["ml-dsa-44", (d, s) => subtle.verify({ name: "ML-DSA-44" }, key, s, d)];
  }
  throw new Error(`unsupported ${jwk.kty}`);
}

const NOW = 1735689600 + 10;

export async function run() {
  const rows = [];
  const check = async (name, message, label, jwk) => {
    const [alg, verifyFn] = await verifierFor(jwk);
    const row = { name: `${name} [${alg}]` };
    for (const engine of ENGINES) {
      const r = await verify(engine, message, { label, alg, verifyFn, now: NOW });
      row[engine] = r.ok ? "pass" : `FAIL ${r.code}: ${r.message}`;
    }
    rows.push(row);
  };
  for (const file of ["web_bot_auth_architecture_v1.json", "web_bot_auth_architecture_v2.json"]) {
    for (const v of load(file)) {
      const fields = [
        ["Signature-Input", v.signature_input],
        ["Signature", v.signature],
        ...(v.signature_agent ? [["Signature-Agent", v.signature_agent]] : []),
      ];
      const tag = v.signature_agent ? "with Signature-Agent" : "no agent";
      await check(`${file.replace(/web_bot_auth_|\.json/g, "")} ${v.label} ${tag}`,
        { kind: "request", method: "GET", url: v.target_url, fields }, v.label, v.key);
    }
  }
  for (const v of load("web_bot_auth_dual_signature_v1.json")) {
    const fields = [["Signature-Input", v.signature_input], ["Signature", v.signature]];
    if (v.signature_agent) fields.push(["Signature-Agent", v.signature_agent]);
    for (const s of v.signatures) {
      await check(`dual ${v.name} ${s.label}`, { kind: "request", method: "GET", url: v.target_url, fields }, s.label, s.key);
    }
  }
  for (const v of load("web_bot_auth_directory_response_v1.json")) {
    const r = v.response;
    const fields = Object.entries(r.headers);
    const label = /^([a-z0-9*_.-]+)=/.exec(r.headers["Signature-Input"])[1];
    const request = { kind: "request", method: v.request.method, url: v.request.target_url, fields: Object.entries(v.request.headers ?? {}) };
    const jwk = v.key ?? JSON.parse(v.response.body ?? "{}").keys?.[0];
    if (!jwk) { rows.push({ name: `directory ${v.name}`, hms: "no key in vector", fms: "no key in vector" }); continue; }
    await check(`directory response ${v.name}`, { kind: "response", status: r.status, fields, request }, label, jwk);
  }
  return rows;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  for (const r of await run()) console.log(`${r.hms.slice(0, 70).padEnd(6)} | ${r.fms.slice(0, 70).padEnd(6)} | ${r.name}`);
}
