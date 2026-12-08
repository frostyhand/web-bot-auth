// Differential fuzz: random requests and component selections, signed by both
// engines with the same deterministic Ed25519 key. Any byte difference is a
// signature-base disagreement. Seeded, so a failure reproduces.
import { sign, fmsBase } from "./engines.mjs";
import { signers } from "./keys.mjs";

let seed = Number(process.argv[2] ?? 1);
const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const pick = (a) => a[Math.floor(rnd() * a.length)];

const HOSTS = ["example.com", "EXAMPLE.com", "a.b.example", "[2001:db8::1]", "127.0.0.1", "xn--caf-dma.example", "café.example"];
const PORTS = ["", ":443", ":80", ":8443", ":1"];
const SCHEMES = ["https", "http"];
const SEGS = ["a", "b%20c", "caf%C3%A9", "café", "%7E", "~", "", "x;y=1", "..", ".", "%2F", "a b", "[x]", "@", "!$&'()*+,;="];
const QS = ["", "?", "?a=1", "?a=1&b=2", "?a=%20&b=+", "?x=caf%C3%A9", "?é=1", "?a=1&a=2", "?a", "?&&", "?q=a%26b", "?%5B%5D=1", "?a=b?c", "?q=~", "?q=*", "?q=%7E%2A", "?q=a!b", "?q=(x)", "?q=it's", "?q=a+b&r=1"];
const FRAGS = ["", "#frag", "#"];
const METHODS = ["GET", "POST", "patch", "OPTIONS", "PROPFIND"];
const NAMES = ["x-a", "x-b", "accept", "content-type", "signature-agent", "cache-control", "x-dict"];
const VALUES = ["1", " 1 ", "a, b", "", "  ", "a,b ,c", 'sig1="https://agent.test"', "a=1, b=2", "max-age=0, no-store", "\tv\t", "é", "x\u0080y"];

function randomMessage() {
  const path = Array.from({ length: Math.floor(rnd() * 4) }, () => pick(SEGS)).join("/");
  const url = `${pick(SCHEMES)}://${pick(HOSTS)}${pick(PORTS)}/${path}${pick(QS)}${pick(FRAGS)}`;
  const fields = [];
  const n = Math.floor(rnd() * 5);
  for (let i = 0; i < n; i++) fields.push([pick(NAMES), pick(VALUES)]);
  return { kind: "request", method: pick(METHODS), url, fields };
}

function randomComponents(m) {
  const pool = ["@method", "@target-uri", "@authority", "@scheme", "@path", "@query"];
  for (const [name] of m.fields) pool.push(name);
  const comps = [];
  const k = 1 + Math.floor(rnd() * 4);
  for (let i = 0; i < k; i++) {
    const c = pick(pool);
    if (!comps.includes(c)) comps.push(c);
  }
  const q = new URL(m.url).search;
  if (q.length > 1 && rnd() < 0.6) {
    const names = [...new URLSearchParams(q).keys()];
    if (names.length) {
      const name = new URLSearchParams([["", pick(names)]]).toString().slice(1).replace(/\+/g, "%20");
      comps.push({ name: "@query-param", params: [["name", name]] });
    }
  }
  if (m.fields.some(([n]) => n === "x-dict") && rnd() < 0.5) comps.push({ name: "x-dict", params: [["key", "b"]] });
  if (m.fields.some(([n]) => n === "signature-agent") && rnd() < 0.5) comps.push({ name: "signature-agent", params: [["key", "sig1"]] });
  return comps;
}

const N = Number(process.argv[3] ?? 3000);
const stats = { n: 0, bothOk: 0, same: 0, diff: 0, onlyHms: 0, onlyFms: 0, bothErr: 0 };
const diffs = [];
const oneSided = [];
for (let i = 0; i < N; i++) {
  let m;
  try { m = randomMessage(); new URL(m.url); } catch { continue; }
  const components = randomComponents(m);
  const params = [["created", 1735689600], ["keyid", "k"], ["tag", "web-bot-auth"]];
  const opts = { label: "sig1", components, params, alg: "ed25519", signFn: signers.ed25519 };
  const [h, f] = [await sign("hms", m, opts), await sign("fms", m, opts)];
  stats.n++;
  if (h.ok && f.ok) {
    stats.bothOk++;
    if (h.signature === f.signature && h.signatureInput === f.signatureInput) stats.same++;
    else { stats.diff++; if (/[~*]|%7e|%2a/i.test(new URL(m.url).search) && components.some((c) => c.name === "@query-param")) stats.diffTildeStar = (stats.diffTildeStar ?? 0) + 1; if (diffs.length < 10) diffs.push({ m, components, base: fmsBase(m, { components, params }).base }); }
  } else if (h.ok) { stats.onlyHms++; oneSided.push(["hms-only", f.code + ": " + f.message, m.url, JSON.stringify(m.fields), JSON.stringify(components)]); }
  else if (f.ok) { stats.onlyFms++; oneSided.push(["fms-only", h.code + ": " + h.message, m.url, JSON.stringify(m.fields), JSON.stringify(components)]); }
  else { stats.bothErr++; oneSided.push(["both-err", "hms " + h.code + ": " + h.message + " | fms " + f.code + ": " + f.message, m.url, JSON.stringify(m.fields), JSON.stringify(components)]); }
}
console.log(JSON.stringify(stats));
for (const d of diffs) console.log("DIFF", JSON.stringify(d));
const groups = new Map();
for (const o of oneSided) { const k = o[0] + " " + o[1].replace(/"[^"]*"/g, '"…"'); groups.set(k, [...(groups.get(k) ?? []), o]); }
for (const [k, v] of groups) console.log(`${v.length}x ${k}\n   e.g. ${v[0][2]} fields=${v[0][3]} comps=${v[0][4]}`);
