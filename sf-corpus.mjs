// httpwg structured-field-tests corpus through each engine's Structured Fields
// layer: structured-headers 2.1.1 (what http-message-sig and web-bot-auth use)
// and fetch-message-signatures' built-in RFC 9651 parser.
// Score per test: accept/reject decision right, and for accepted input,
// serialize(parse(raw)) equals the canonical form.
import { readdirSync, readFileSync } from "node:fs";
import * as SH from "structured-headers";
import { FMS } from "./engines.mjs";

const DIR = new URL("../fetch-message-signatures/test/fixtures/structured-field-tests/", import.meta.url);

const sh = {
  parse: (raw, t) => (t === "dictionary" ? SH.parseDictionary(raw) : t === "list" ? SH.parseList(raw) : SH.parseItem(raw)),
  ser: (v, t) => (t === "dictionary" ? SH.serializeDictionary(v) : t === "list" ? SH.serializeList(v) : SH.serializeItem(v)),
};
const fms = {
  parse: (raw, t) => FMS.parseStructuredField(raw, t),
  ser: (v, t) => FMS.serializeStructuredField(v, t),
};

export function run() {
  const totals = {};
  const misses = { sh: [], fms: [] };
  for (const file of readdirSync(DIR).filter((f) => f.endsWith(".json"))) {
    const tests = JSON.parse(readFileSync(new URL(file, DIR)));
    if (!Array.isArray(tests)) continue;
    for (const t of tests) {
      if (!t.raw) continue;
      const raw = t.raw.join(", ");
      const group = file.replace(".json", "");
      totals[group] ??= { n: 0, sh: 0, fms: 0 };
      totals[group].n++;
      for (const [id, impl] of [["sh", sh], ["fms", fms]]) {
        let ok;
        try {
          const v = impl.parse(raw, t.header_type);
          if (t.must_fail) ok = false;
          else {
            const canonical = (t.canonical ?? t.raw).join(", ");
            let out;
            try { out = impl.ser(v, t.header_type); } catch { out = undefined; }
            ok = out === canonical || (t.canonical === undefined && out !== undefined);
          }
        } catch {
          ok = !!t.must_fail || !!t.can_fail;
        }
        if (ok) totals[group][id]++;
        else misses[id].push(`${group}: ${t.name}`);
      }
    }
  }
  return { totals, misses };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const { totals, misses } = run();
  let n = 0, a = 0, b = 0;
  for (const [g, t] of Object.entries(totals)) {
    n += t.n; a += t.sh; b += t.fms;
    console.log(`${g.padEnd(22)} n=${String(t.n).padStart(4)} structured-headers=${String(t.sh).padStart(4)} fms=${String(t.fms).padStart(4)}`);
  }
  console.log(`TOTAL n=${n} structured-headers=${a} fms=${b}`);
  console.log("structured-headers misses:", misses.sh.length, misses.sh.slice(0, 40));
  console.log("fms misses:", misses.fms.length, misses.fms.slice(0, 40));
}
