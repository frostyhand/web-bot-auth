// Non-ASCII target URI on a descriptor, with and without a covered derived component.
import { sign } from "./engines.mjs";
import { signers } from "./keys.mjs";
for (const [label, url, components] of [
  ["non-ASCII path, covers only a header", "http://example.com/café", ["x-a"]],
  ["non-ASCII path, covers @path", "http://example.com/café", ["@path"]],
  ["percent-encoded path, covers only a header", "http://example.com/caf%C3%A9", ["x-a"]],
]) {
  const m = { kind: "request", method: "GET", url, fields: [["x-a", "1"]] };
  const opts = { label: "sig1", components, params: [["created", 1735689600], ["keyid", "k"]], alg: "ed25519", signFn: signers.ed25519 };
  const out = [];
  for (const e of ["hms", "fms"]) {
    const r = await sign(e, m, opts);
    out.push(r.ok ? `${e}=signs` : `${e}=refuses (${JSON.stringify(r)})`);
  }
  console.log(`${label}: ${out.join(" | ")}`);
}
