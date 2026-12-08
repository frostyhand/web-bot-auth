// Hand-built Signature-Input/Signature edge cases. The signature is made over
// the base RFC 9421 prescribes (computed here by hand), and each engine must
// reach the stated verdict.
import { ENGINES, verify } from "./engines.mjs";
import { signers, verifiers, toB64 } from "./keys.mjs";

const URL_ = "https://example.com/p";
const enc = new TextEncoder();
async function sigOver(base) {
  return toB64(await signers.ed25519(enc.encode(base)));
}

// [name, expect, signatureInputMember (raw, as sent), canonical params line for the base, components lines, extra fields, signature-field override]
const CASES = [
  ["canonical baseline", true, '("@authority");created=1735689600;keyid="k"', null, ['"@authority": example.com']],
  ["non-canonical whitespace inside inner list", true, '( "@authority"   "@method" );created=1735689600;keyid="k"',
    '("@authority" "@method");created=1735689600;keyid="k"', ['"@authority": example.com', '"@method": GET']],
  ["decimal parameter kept as 1.0", true, '("@authority");created=1735689600;keyid="k";x=1.0', null, ['"@authority": example.com']],
  ["decimal parameter 1.50 canonicalised to 1.5", true, '("@authority");created=1735689600;keyid="k";x=1.50',
    '("@authority");created=1735689600;keyid="k";x=1.5', ['"@authority": example.com']],
  ["token-valued parameter", true, '("@authority");created=1735689600;keyid="k";x=tok', null, ['"@authority": example.com']],
  ["boolean parameter ;x (true)", true, '("@authority");created=1735689600;keyid="k";x', null, ['"@authority": example.com']],
  ["byte-sequence parameter", true, '("@authority");created=1735689600;keyid="k";x=:AQID:', null, ['"@authority": example.com']],
  ["RFC 9651 Date parameter", true, '("@authority");created=1735689600;keyid="k";x=@1735689600', null, ['"@authority": example.com']],
  ["RFC 9651 Display String parameter", true, '("@authority");created=1735689600;keyid="k";x=%"caf%c3%a9"', null, ['"@authority": example.com']],
  ["second signature on its own field lines", true, '("@authority");created=1735689600;keyid="k"', null, ['"@authority": example.com'], [["Signature-Input", 'other=("@method");created=1'], ["Signature", "other=:AA==:"]]],
  ["uppercase component name (must fail)", false, '("@Authority");created=1735689600;keyid="k"', null, ['"@Authority": example.com']],
  ["duplicate component (must fail)", false, '("@authority" "@authority");created=1735689600;keyid="k"', null, ['"@authority": example.com', '"@authority": example.com']],
  ["created with 16 digits (must fail)", false, '("@authority");created=1735689600000000;keyid="k"', null, ['"@authority": example.com']],
  ["component given as token not string (must fail)", false, '(authority);created=1735689600;keyid="k"', null, ['"authority": example.com']],
  ["covered field absent (must fail)", false, '("x-missing");created=1735689600;keyid="k"', null, ['"x-missing": ']],
  ["duplicate label in Signature-Input (must fail or take last)", "either", '("@authority");created=1735689600;keyid="k"', null, ['"@authority": example.com'], [], "dup"],
];

export async function run() {
  const rows = [];
  for (const [name, expect, input, canonical, lines, extra = [], mode] of CASES) {
    const base = [...lines, `"@signature-params": ${canonical ?? input}`].join("\n");
    const value = await sigOver(base);
    const inputField = mode === "dup" ? `sig1=("@method");created=1;keyid="z", sig1=${input}` : `sig1=${input}`;
    const message = {
      kind: "request", method: "GET", url: URL_,
      fields: [...extra, ["Signature-Input", inputField], ["Signature", `sig1=:${value}:`]],
    };
    const row = { name, expect };
    for (const engine of ENGINES) {
      const r = await verify(engine, message, { label: "sig1", alg: "ed25519", verifyFn: verifiers.ed25519, now: 1735689610 });
      const verdict = r.ok ? "accept" : `reject (${r.code}: ${r.message.slice(0, 70)})`;
      row[engine] = expect === "either" ? verdict : (r.ok === expect ? "pass" : "FAIL ") + (r.ok === expect ? "" : verdict);
    }
    rows.push(row);
  }
  return rows;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  for (const r of await run()) console.log(`${r.name}\n   hms: ${r.hms}\n   fms: ${r.fms}`);
}
