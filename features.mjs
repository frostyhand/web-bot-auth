// Per-feature matrix. For each case both engines sign the same message with the
// same deterministic Ed25519 key; identical bytes mean identical signature
// bases. Each engine's output is then verified by both engines.
import { ENGINES, sign, verify, fmsBase } from "./engines.mjs";
import { signers, verifiers } from "./keys.mjs";

const NOW = 1735689600;
const P = [["created", NOW], ["keyid", "k"]];
const req = (url, fields = [], method = "GET") => ({ kind: "request", method, url, fields });
const c = (name, params) => ({ name, params });

export const FEATURES = [
  // derived components
  ["@method", req("https://example.com/"), ["@method"]],
  ["@method lowercase verb (case kept)", req("https://example.com/", [], "patch"), ["@method"]],
  ["@target-uri", req("https://example.com/a/b?x=1"), ["@target-uri"]],
  ["@authority", req("https://example.com/"), ["@authority"]],
  ["@authority default port :443 dropped", req("https://example.com:443/"), ["@authority"]],
  ["@authority non-default port", req("https://example.com:8443/"), ["@authority"]],
  ["@authority IPv6", req("https://[2001:db8::1]:8443/"), ["@authority"]],
  ["@authority uppercase host", req("https://EXAMPLE.com/"), ["@authority"]],
  ["@scheme", req("http://example.com/"), ["@scheme"]],
  ["@request-target", { ...req("https://example.com/p?q=1"), requestTarget: "/p?q=1" }, ["@request-target"]],
  ["@path", req("https://example.com/a/b"), ["@path"]],
  ["@path percent-encoded", req("https://example.com/caf%C3%A9/%7Euser"), ["@path"]],
  ["@path empty", req("https://example.com"), ["@path"]],
  ["@query", req("https://example.com/?a=1&b=2"), ["@query"]],
  ["@query absent", req("https://example.com/"), ["@query"]],
  ["@query bare ?", req("https://example.com/?"), ["@query"]],
  ["@query-param", req("https://example.com/?Pet=dog&x=1"), [c("@query-param", [["name", "Pet"]])]],
  ["@query-param encoded", req("https://example.com/?var=this%20is%20a%20big%0Amultiline%20value"), [c("@query-param", [["name", "var"]])]],
  ["@query-param with ~ and *", req("https://example.com/?q=a~b*c"), [c("@query-param", [["name", "q"]])]],
  ["@status (response)", { kind: "response", status: 200, fields: [] }, ["@status"]],
  // fields
  ["field", req("https://example.com/", [["X-A", "1"]]), ["x-a"]],
  ["field repeated lines", req("https://example.com/", [["X-A", "1"], ["X-A", "2"]]), ["x-a"]],
  ["field surrounding whitespace", req("https://example.com/", [["X-A", "  v  "]]), ["x-a"]],
  ["field empty value", req("https://example.com/", [["X-A", ""]]), ["x-a"]],
  ["field ;sf list", { ...req("https://example.com/", [["X-L", "a,   b;p=1 ,c"]]), structuredFields: { "x-l": "list" } }, [c("x-l", [["sf", true]])]],
  ["field ;sf dictionary", { ...req("https://example.com/", [["X-D", "a=1,    b=2;x=1;y=2,   c=(a   b   c)"]]), structuredFields: { "x-d": "dictionary" } }, [c("x-d", [["sf", true]])]],
  ["field ;key dictionary member", req("https://example.com/", [["X-D", "a=1, b=2"]]), [c("x-d", [["key", "b"]])]],
  ["field ;key over repeated lines", req("https://example.com/", [["X-D", "a=1"], ["X-D", "b=2"]]), [c("x-d", [["key", "b"]])]],
  ["field ;bs", req("https://example.com/", [["X-B", "value, with, commas"]]), [c("x-b", [["bs", true]])]],
  ["Signature-Agent ;key (WBA)", req("https://example.com/", [["Signature-Agent", 'sig1="https://agent.test"']]), ["@authority", c("signature-agent", [["key", "sig1"]])]],
  ["response field ;req", { kind: "response", status: 200, fields: [], request: req("https://example.com/r", [["X-R", "1"]]) }, ["@status", c("x-r", [["req", true]]), c("@path", [["req", true]])]],
  // parameters
  ["all WBA parameters", req("https://example.com/"), ["@authority"],
    [["created", NOW], ["expires", NOW + 60], ["keyid", "k"], ["alg", "ed25519"], ["nonce", "n"], ["tag", "web-bot-auth"]]],
  ["unknown parameter", req("https://example.com/"), ["@authority"], [...P, ["foo", "bar"]]],
];

export async function run() {
  const rows = [];
  for (const [name, message, components, params = P] of FEATURES) {
    const out = { name };
    const signed = {};
    for (const engine of ENGINES) {
      signed[engine] = await sign(engine, message, {
        label: "sig1", components, params, alg: "ed25519", signFn: signers.ed25519,
      });
      out[`${engine}Sign`] = signed[engine].ok ? "ok" : `${signed[engine].code}: ${signed[engine].message}`;
    }
    out.sameBytes =
      signed.hms.ok && signed.fms.ok
        ? signed.hms.signature === signed.fms.signature && signed.hms.signatureInput === signed.fms.signatureInput
        : null;
    for (const signer of ENGINES) {
      if (!signed[signer].ok) continue;
      const fields = [
        ...message.fields,
        ["Signature-Input", signed[signer].signatureInput],
        ["Signature", signed[signer].signature],
      ];
      for (const verifier of ENGINES) {
        const v = await verify(verifier, { ...message, fields }, {
          label: "sig1", alg: "ed25519", verifyFn: verifiers.ed25519, now: NOW,
        });
        out[`${signer}->${verifier}`] = v.ok ? "ok" : `${v.code}: ${v.message}`;
      }
    }
    if (out.sameBytes === false) {
      out.fmsBase = fmsBase(message, { components, params }).base;
      out.hmsInput = signed.hms.signatureInput;
      out.fmsInput = signed.fms.signatureInput;
    }
    rows.push(out);
  }
  return rows;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  for (const r of await run()) {
    const cell = (k) => (r[k] ?? "-").slice(0, 60);
    console.log(
      `${r.name}\n   sign hms=${cell("hmsSign")} fms=${cell("fmsSign")} same=${r.sameBytes}\n   hms->hms=${cell("hms->hms")} hms->fms=${cell("hms->fms")} fms->hms=${cell("fms->hms")} fms->fms=${cell("fms->fms")}`
    );
    if (r.sameBytes === false) console.log("   DIFF hms:", r.hmsInput, "\n        fms:", r.fmsInput, "\n   fmsBase:", JSON.stringify(r.fmsBase));
  }
}
